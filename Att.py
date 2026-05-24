"""
attacker.py — ADS-B Attack Demonstration Script
================================================
Demonstrates three attack types against AuthADS:

  1. SPOOFING     — Forge position frames for a victim ICAO with fake coordinates.
                    No valid auth tag, so the receiver flags it as UNAUTHENTICATED.

  2. REPLAY       — Record legitimate auth+position frames then re-broadcast them.
                    Receiver detects duplicate / too-old counter values.

  3. COUNTER JUMP — Send a fake auth frame with a counter far ahead of the current
                    window (Ci = base + MAX_JUMP + 1). Receiver flags TOO_FAR AHEAD.

Usage:
    python3 attacker.py --attack spoof
    python3 attacker.py --attack replay
    python3 attacker.py --attack counterjump
    python3 attacker.py --attack all        # run all three in sequence

The script connects to the same Ivy bus as sender.py / receiver.py.
Run the legitimate sender first so the receiver has a synced window to attack.
"""

import argparse
import hashlib
import time
import random

from ivy.std_api import IvyInit, IvyStart, IvyStop, IvySendMsg, IvyBindMsg, IvyUnbindMsg

# ── Config (must match sender.py) ─────────────────────────────────────────
IVY_BUS     = "224.255.255.255:2010"
VICTIM_ICAO = "BAD123"          # ICAO we are attacking / impersonating

# A plausible-looking "attacker" ICAO for spoof frames
ATTACKER_ICAO = "DEAD01"

# ── Crypto helpers (same as sender) ───────────────────────────────────────

def chain(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def get_tag(icao: str, key: str, counter: int) -> str:
    raw = icao + key + str(counter)
    return hashlib.sha256(raw.encode()).hexdigest()[:6].upper()


def build_me_field(icao: str, key: str, counter: int) -> str:
    tag_hex      = get_tag(icao, key, counter)
    tc_bin       = format(27, '05b')            # TC=27 (auth)
    counter_bin  = format(counter, '020b')
    tag_bin      = format(int(tag_hex, 16), '024b')
    reserved_bin = '0' * 7
    me_bin       = tc_bin + counter_bin + tag_bin + reserved_bin
    return hex(int(me_bin, 2))[2:].upper().zfill(14)


def build_auth_frame(icao: str, key: str, counter: int) -> str:
    return "8D" + icao + build_me_field(icao, key, counter) + "576098"


def build_spoof_auth_frame(icao: str, counter: int) -> str:
    """
    Auth frame with a RANDOM (invalid) tag — simulates an attacker who
    does not know K0 trying to forge authentication.
    """
    fake_tag    = format(random.randint(0, 0xFFFFFF), '06X')
    tc_bin       = format(27, '05b')
    counter_bin  = format(counter, '020b')
    tag_bin      = format(int(fake_tag, 16), '024b')
    reserved_bin = '0' * 7
    me_bin       = tc_bin + counter_bin + tag_bin + reserved_bin
    me_hex       = hex(int(me_bin, 2))[2:].upper().zfill(14)
    return "8D" + icao + me_hex + "AABBCC"


def build_position_frame(icao: str, lat: float, lon: float, alt: int) -> str:
    """
    Build a minimal TC=11 (airborne position) ADS-B frame.
    Values are illustrative — real CPR encoding omitted for clarity.
    """
    tc      = 11                          # airborne position
    alt_enc = (alt // 25) & 0x1FFF        # 13-bit Gillham-like
    lat_cpr = int((lat + 90)  / 180 * (2**17)) & 0x1FFFF
    lon_cpr = int((lon + 180) / 360 * (2**17)) & 0x1FFFF

    me_val  = (
        (tc      << 51) |
        (alt_enc << 38) |
        (0       << 37) |
        (0       << 36) |   # CPR format bit
        (lat_cpr << 17) |
        lon_cpr
    )

    pos_me_hex = hex(me_val)[2:].upper().zfill(14)
    return "8D" + icao + pos_me_hex + "000000"

# ── Ivy callbacks ──────────────────────────────────────────────────────────

captured_frames: list[str] = []   # used by the replay attack

def on_connect(agent, *args):
    print(f"[IVY]  {agent} connected")

def on_disconnect(agent, *args):
    print(f"[IVY]  {agent} disconnected")

def on_capture(agent, *args):
    """Record every frame we see on the bus for the replay attack."""
    raw = args[0].strip().upper()
    if len(raw) == 28:
        captured_frames.append(raw)


# ══════════════════════════════════════════════════════════════════════════
# ATTACK 1 — SPOOFING
# ══════════════════════════════════════════════════════════════════════════

def attack_spoof(n_frames: int = 10):
    """
    Send <n_frames> position frames impersonating VICTIM_ICAO with fake
    coordinates, each followed by a forged auth frame with an invalid tag.

    Expected receiver output:
        [MSG]  8DBAD123...          ← position frame accepted (no auth yet)
        [AUTH] BAD123 | Ci=X | INVALID  (expected=... got=...)
    """
    print("\n" + "═"*60)
    print("  ATTACK 1: SPOOFING")
    print("  Injecting fake position frames for ICAO:", VICTIM_ICAO)
    print("  Auth tags are randomly forged — no K0 knowledge.")
    print("═"*60 + "\n")

    fake_lat = 48.8566 + random.uniform(-0.5, 0.5)   # near Paris
    fake_lon =  2.3522 + random.uniform(-0.5, 0.5)
    fake_alt = 35000

    for i in range(1, n_frames + 1):
        # 1. Inject a spoofed position frame
        pos_frame = build_position_frame(VICTIM_ICAO, fake_lat, fake_lon, fake_alt)
        IvySendMsg(pos_frame)
        print(f"[SPOOF] Sent position frame #{i}  lat={fake_lat:.4f} lon={fake_lon:.4f}")
        time.sleep(0.8)

        # 2. Every 5 position frames, inject a forged auth frame
        if i % 5 == 0:
            forged_ci = i // 5
            auth_frame = build_spoof_auth_frame(VICTIM_ICAO, forged_ci)
            IvySendMsg(auth_frame)
            print(f"[SPOOF] Sent FORGED auth  Ci={forged_ci}  frame={auth_frame}")
            time.sleep(0.5)

        fake_lat += 0.01   # "move" the fake aircraft

    print("\n[SPOOF] Attack complete. Receiver should show INVALID tags.\n")


# ══════════════════════════════════════════════════════════════════════════
# ATTACK 2 — REPLAY
# ══════════════════════════════════════════════════════════════════════════

def attack_replay(listen_secs: int = 30, replay_count: int = 3):
    """
    Phase A — listen on the Ivy bus and record legitimate frames.
    Phase B — re-broadcast the captured frames <replay_count> times.

    Expected receiver output for replayed AUTH frames:
        [AUTH] BAD123 | Ci=X | DUPLICATE   already verified, ignored
        or
        [AUTH] BAD123 | Ci=X | TOO OLD     (base=Y) late/lost frame
    """
    print("\n" + "═"*60)
    print("  ATTACK 2: REPLAY")
    print(f"  Phase A — sniffing for {listen_secs}s …")
    print("═"*60 + "\n")

    captured_frames.clear()
    binding = IvyBindMsg(on_capture, "(.*)")
    time.sleep(listen_secs)
    IvyUnbindMsg(binding)

    print(f"[REPLAY] Captured {len(captured_frames)} frame(s).")

    if not captured_frames:
        print("[REPLAY] Nothing captured — is sender.py running? Aborting.\n")
        return

    print(f"\n[REPLAY] Phase B — replaying {len(captured_frames)} frames "
          f"× {replay_count} times …\n")

    for run in range(1, replay_count + 1):
        print(f"  ── Replay run {run}/{replay_count} ──")
        for frame in captured_frames:
            IvySendMsg(frame)
            time.sleep(0.3)

    print("\n[REPLAY] Attack complete. "
          "Receiver should show DUPLICATE / TOO OLD for auth frames.\n")


# ══════════════════════════════════════════════════════════════════════════
# ATTACK 3 — COUNTER JUMP  (causes TOO_FAR AHEAD)
# ══════════════════════════════════════════════════════════════════════════

def attack_counter_jump(jump: int = 50, n_frames: int = 5):
    """
    Send auth frames with a counter value far beyond the current window
    (current_base + jump).  The attacker has no K0, so tags are random.

    Expected receiver output:
        [AUTH] BAD123 | Ci=X | TOO FAR AHEAD   (base=Y) possible spoof

    If jump <= MAX_JUMP (20), the receiver will instead try to verify and
    return INVALID — increase jump to trigger the window guard.
    """
    print("\n" + "═"*60)
    print("  ATTACK 3: COUNTER JUMP")
    print(f"  Sending auth frames with counter offset +{jump} from now.")
    print("  Designed to trip the MAX_JUMP guard in the receiver.")
    print("═"*60 + "\n")

    # We don't know the real current counter, so we start high and climb.
    # The receiver's window_base starts at 1 and advances on each VALID auth.
    # After the sender has sent ~N auth frames, window_base ≈ N+1.
    # We overshoot by <jump>.
    base_guess = 200          # safe over-estimate after sender has been running
    for i in range(n_frames):
        ci         = base_guess + jump + i
        auth_frame = build_spoof_auth_frame(VICTIM_ICAO, ci)
        IvySendMsg(auth_frame)
        print(f"[JUMP] Sent forged auth  Ci={ci}  frame={auth_frame}")
        time.sleep(1)

    print("\n[JUMP] Attack complete. "
          "Receiver should show TOO FAR AHEAD for every frame.\n")


# ══════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="AuthADS Attack Demonstration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Attacks:
  spoof        Inject fake position + forged auth frames (random tags)
  replay       Sniff legitimate frames then re-broadcast them
  counterjump  Send auth frames with far-future counter values
  all          Run all three in sequence
        """
    )
    parser.add_argument(
        "--attack", choices=["spoof", "replay", "counterjump", "all"],
        default="all", help="Which attack to run (default: all)"
    )
    parser.add_argument(
        "--listen", type=int, default=30,
        help="Seconds to sniff before replay (default: 30)"
    )
    args = parser.parse_args()

    IvyInit("Attacker", "Attacker Ready", 0, on_connect, on_disconnect)
    IvyStart(IVY_BUS)
    time.sleep(2)

    print(f"\n[ATTACKER] Connected to Ivy bus {IVY_BUS}")
    print(f"[ATTACKER] Target ICAO: {VICTIM_ICAO}\n")

    if args.attack in ("spoof", "all"):
        attack_spoof()
        time.sleep(2)

    if args.attack in ("replay", "all"):
        attack_replay(listen_secs=args.listen)
        time.sleep(2)

    if args.attack in ("counterjump", "all"):
        attack_counter_jump()

    IvyStop()
    print("[ATTACKER] Done.")


if __name__ == "__main__":
    main()