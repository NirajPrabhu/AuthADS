"""
receiver_fixed.py — AuthADS Receiver (Attack-Aware)
====================================================
Key fix over receiver.py:
    The original receiver silently dropped frames from ICAOs not in its
    provisioned list, printing only "UNKNOWN — no provisioned K0".  This
    meant every attack frame was rejected before tag verification even ran.

    This version distinguishes two cases:

      A) KNOWN ICAO  (K0 provisioned)
         → full cryptographic verification as before.

      B) UNKNOWN ICAO  (no K0)
         → parse the frame, print the raw counter + tag, and flag it as
           UNAUTHENTICATED.  The receiver cannot verify the tag but it CAN
           detect that the aircraft is transmitting with no authentication
           context — which is itself a security signal.

This lets the attack demonstrations produce meaningful output:
  - SPOOF frames from VICTIM_ICAO are verified (INVALID tag).
  - REPLAY frames hit DUPLICATE / TOO_OLD.
  - COUNTER_JUMP frames hit TOO_FAR_AHEAD.
  - Frames from wholly unknown ICAOs are logged as UNAUTHENTICATED.

Usage:
    python3 receiver_fixed.py                        # local mode (reads .k0 files)
    python3 receiver_fixed.py --server 10.1.109.158  # remote / trust-server mode
"""

import argparse
import hashlib
import json
import time
import requests

from cryptography.fernet import Fernet
from pyhsslms import HssLmsPublicKey
from ivy.std_api import IvyInit, IvyStart, IvyBindMsg, IvyMainLoop

# ── pyModeS compatibility helper ───────────────────────────────────────────

def get_typecode(msg):
    try:
        return int(msg[8:10], 16) >> 3
    except Exception:
        return None

# ── Config ─────────────────────────────────────────────────────────────────

AIRCRAFT_LIST = ["BAD123", "4840D6", "A1B2C3", "C0FFEE"]
KEY_NAME      = "authads_lms_key"
IVY_BUS       = "224.255.255.255:2010"

WINDOW_SIZE   = 10
MAX_JUMP      = 20

# ── Args ───────────────────────────────────────────────────────────────────

parser = argparse.ArgumentParser(description="AuthADS Receiver (Fixed)")
parser.add_argument("--server", default="127.0.0.1",
                    help="Trust server IP (default: 127.0.0.1 = local mode)")
args = parser.parse_args()

TRUST_SERVER_URL = f"http://{args.server}:5000"
LOCAL_MODE       = (args.server == "127.0.0.1")

# ── Step 1 — Load K0 ───────────────────────────────────────────────────────

aircraft_keys: dict[str, str] = {}

if LOCAL_MODE:
    for icao in AIRCRAFT_LIST:
        k0_file = f"{icao}.k0"
        try:
            with open(k0_file, "r") as f:
                k0 = f.read().strip()
            aircraft_keys[icao] = k0
            #print(f"[RECEIVER] [{icao}] K0 loaded: {k0[:16]}...")
        except FileNotFoundError:
            # Not an error — some ICAOs may not have .k0 yet.
            #print(f"[RECEIVER] [{icao}] .k0 file not found — will flag as UNAUTHENTICATED")
            print(f"")
else:
    print(f"[RECEIVER] Remote mode — fetching K0 from {TRUST_SERVER_URL}\n")
    try:
        public_key = HssLmsPublicKey(KEY_NAME)
    except Exception:
        print(f"[ERROR] Cannot load '{KEY_NAME}.pub'.")
        exit(1)

    for icao in AIRCRAFT_LIST:
        try:
            response = requests.get(f"{TRUST_SERVER_URL}/trust/{icao}", timeout=10)
            response.raise_for_status()
        except Exception as e:
            print(f"[RECEIVER] WARN: could not fetch K0 for {icao}: {e}")
            continue

        data              = response.json()
        encrypted_package = bytes.fromhex(data["encrypted_package"])
        signature         = bytes.fromhex(data["signature"])
        aes_key           = data["aes_key"].encode()

        if not public_key.verify(encrypted_package, signature):
            print(f"[RECEIVER] LMS signature INVALID for {icao}. Skipping.")
            continue

        cipher    = Fernet(aes_key)
        decrypted = cipher.decrypt(encrypted_package)
        package   = json.loads(decrypted.decode())

        if package["validity_end"] < int(time.time()):
            print(f"[RECEIVER] Trust package expired for {icao}. Skipping.")
            continue

        k0 = package["k0"]
        aircraft_keys[icao] = k0
        #print(f"[RECEIVER] [{icao}] K0 provisioned: {k0[:16]}...")

print()

# ── Step 2 — Per-aircraft sliding-window state ────────────────────────────

class AircraftState:
    """
    Crypto + sliding window state for a single ICAO.

    Late-join handling:
        First frame syncs window_base to its Ci, so a receiver that
        starts mid-stream doesn't reject everything as TOO_FAR.
    """

    def __init__(self, icao: str, k0: str):
        self.icao        = icao
        self.k0          = k0
        self.window_base = 1
        self.seen        = set()
        self._key_cache: dict[int, str] = {}
        self.synced      = False

    def _chain(self, key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()

    def _derive_key(self, ci: int) -> str:
        if ci in self._key_cache:
            return self._key_cache[ci]

        start_ci, start_key = 0, self.k0
        for cached_ci in sorted(self._key_cache):
            if cached_ci <= ci:
                start_ci, start_key = cached_ci, self._key_cache[cached_ci]

        key = start_key
        for _ in range(start_ci, ci):
            key = self._chain(key)

        self._key_cache[ci] = key
        return key

    def _compute_tag(self, ci: int) -> str:
        ki  = self._derive_key(ci)
        raw = self.icao + ki + str(ci)
        return hashlib.sha256(raw.encode()).hexdigest()[:6].upper()

    def verify(self, ci: int, received_tag: str):
        """
        Returns (status, expected_tag | None).
        Statuses: VALID | DUPLICATE | TOO_OLD | TOO_FAR | INVALID
        """
        if not self.synced:
            self.window_base = ci

        if ci < self.window_base:
            return "TOO_OLD", None

        if ci > self.window_base + MAX_JUMP:
            return "TOO_FAR", None

        if ci in self.seen:
            return "DUPLICATE", None

        expected_tag = self._compute_tag(ci)
        if received_tag != expected_tag:
            return "INVALID", expected_tag

        # Accept
        self.synced = True
        self.seen.add(ci)
        new_base         = ci + 1
        self.seen        = {c for c in self.seen if c >= new_base}
        self.window_base = new_base
        self._key_cache  = {k: v for k, v in self._key_cache.items()
                            if k >= self.window_base - 1}
        return "VALID", expected_tag


# Build per-aircraft DB for known ICAOs only
aircraft_db: dict[str, AircraftState] = {}
for icao, k0 in aircraft_keys.items():
    aircraft_db[icao] = AircraftState(icao, k0)

print()

# ── Step 3 — Message processing ───────────────────────────────────────────

def clean_message(raw: str) -> str:
    return ''.join(c for c in raw.strip().upper() if c in "0123456789ABCDEF")


def decode_auth_payload(payload_hex: str):
    """Decode the 56-bit ME field of a TC=27 auth frame."""
    bits    = bin(int(payload_hex, 16))[2:].zfill(56)
    counter = int(bits[5:25], 2)
    tag     = hex(int(bits[25:49], 2))[2:].upper().zfill(6)
    return tag, counter


def process_message(raw_msg: str):
    msg = clean_message(raw_msg)

    if len(msg) != 28:
        return   # Ivy control / short messages — skip silently

    tc = get_typecode(msg)
    if tc is None:
        print(f"[RAW]   {msg}")
        return

    # ── TC=27: Authentication frame ─────────────────────────────────────
    if tc == 27:
        icao             = msg[2:8]
        payload          = msg[8:22]
        received_tag, ci = decode_auth_payload(payload)

        # ── CASE A: K0 is provisioned → full crypto verification ─────────
        if icao in aircraft_db:
            aircraft                 = aircraft_db[icao]
            status, expected_tag     = aircraft.verify(ci, received_tag)
            base                     = aircraft.window_base

            """labels = {
                "VALID":     f"✔  VALID           (window base → {base})",
                "DUPLICATE": f"⟳  DUPLICATE        already verified, ignored",
                "TOO_OLD":   f"↙  TOO OLD          (base={base}) late/lost frame",
                "TOO_FAR":   f"⚠  TOO FAR AHEAD   (base={base}) possible spoof",
                "INVALID":   f"✘  INVALID          (expected={expected_tag} got={received_tag})",
            }"""
            labels = {
                "VALID": f" Tag={received_tag} is VALID           ",
                "DUPLICATE": f"⟳  DUPLICATE        already verified, ignored",
                "TOO_OLD": f"↙  TOO OLD          (base={base}) late/lost frame",
                "TOO_FAR": f"⚠  TOO FAR AHEAD   (base={base}) possible spoof",
                "INVALID": f"✘  INVALID          (expected={expected_tag} got={received_tag})",
            }
            print(f"[MSG]   {msg}")
            print(f"[AUTH]  {icao}  | {labels.get(status, status)}")

        # ── CASE B: K0 not provisioned → log but flag UNAUTHENTICATED ────
        #
        #    FIX vs original receiver:
        #    The original code returned here with just "UNKNOWN — no K0".
        #    We now parse the frame and report what we *can* know:
        #    the ICAO, counter, and claimed tag.  Without K0 we cannot
        #    verify the tag, but we CAN signal that this aircraft has no
        #    trust anchor — which is exactly what an attacker relies on.
        else:
            print(f"[AUTH]  {icao} | Ci={ci:<5} | "
                  f"⚡ UNAUTHENTICATED  tag={received_tag}  (no K0 — cannot verify)")

    # ── Normal ADS-B frame ───────────────────────────────────────────────
    else:
        icao = msg[2:8]
        auth_marker = " [KNOWN]" if icao in aircraft_db else " [UNKNOWN ICAO]"
        #print(f"[MSG]   {msg}{auth_marker}")
        print(f"[MSG]   {msg}")

# ── Step 4 — Ivy bus ──────────────────────────────────────────────────────

def on_connect(agent, *args):    print(f"[IVY]  {agent} connected")
def on_disconnect(agent, *args): print(f"[IVY]  {agent} disconnected")
def on_message(agent, *args):    process_message(args[0])

IvyInit("AuthADS-Receiver-Fixed", "Receiver Ready", 0)
IvyStart(IVY_BUS)
IvyBindMsg(on_message, "(.*)")

print(f"[RECEIVER] Listening on Ivy bus {IVY_BUS}")
print("[RECEIVER] Waiting for ADS-B frames…\n")

try:
    IvyMainLoop()
except KeyboardInterrupt:
    print("\n[RECEIVER] Stopped.")