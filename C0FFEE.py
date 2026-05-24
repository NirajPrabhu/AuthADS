import hashlib
import time
from ivy.std_api import *

# ── Config ─────────────────────────────────────────────────────────────────
K0   = input("Enter K0 (root key): ").strip()
ICAO = "C0FFEE"

# Single source of truth for the counter — starts at 0, only ever increases.
auth_counter = 0

# Current chain key — advances one step per auth frame transmitted.
current_key = K0

# ── Crypto helpers ─────────────────────────────────────────────────────────

def chain(key: str) -> str:
    """One step forward in the hash chain: H(key)."""
    return hashlib.sha256(key.encode()).hexdigest()


def get_tag(icao: str, key: str, counter: int) -> str:
    """
    Ti = Truncate24( SHA256( ICAO || Ki || Ci ) )
    Returns 6 uppercase hex characters (24 bits).
    """
    raw = icao + key + str(counter)
    return hashlib.sha256(raw.encode()).hexdigest()[:6].upper()


# ── Frame builder ──────────────────────────────────────────────────────────

def build_me_field(icao: str, key: str, counter: int) -> str:
    """
    Pack the 56-bit ME field for a TC=31 auth frame.

    Bit layout:
        [0:5]   TC=31     (5 bits)
        [5:25]  Counter   (20 bits)
        [25:49] Auth tag  (24 bits)
        [49:56] Reserved  (7 bits)

    Returns 14 uppercase hex characters.
    """
    tag_hex      = get_tag(icao, key, counter)
    tc_bin       = format(27, '05b')
    counter_bin  = format(counter, '020b')
    tag_bin      = format(int(tag_hex, 16), '024b')
    reserved_bin = '0' * 7
    me_bin       = tc_bin + counter_bin + tag_bin + reserved_bin
    return hex(int(me_bin, 2))[2:].upper().zfill(14)


def build_auth_frame(icao: str, key: str, counter: int) -> str:
    """
    Full 112-bit ADS-B Extended Squitter for authentication.
    DF=8D | ICAO (3B) | ME (7B) | CRC placeholder (3B)
    """
    return "8D" + icao + build_me_field(icao, key, counter) + "576098"


# ── Stream generator ───────────────────────────────────────────────────────

def stream_generator():
    """
    Broadcast ADS-B frames from ac1.txt over Ivy.
    Every 10 regular frames, advance the chain and send one auth frame.

    Key fixes vs original code:
      - auth_counter and current_key are the only counter/key state.
        No shadowed local `count` variable.
      - current_key advances BEFORE the auth frame is sent, so
        the receiver and sender always agree on Ki for counter Ci.
    """
    global auth_counter, current_key

    with open("ac3.txt", "r") as f:
        lines = [line.strip() for line in f if line.strip()]

    local_frame_count = 0

    for line in lines:
        IvySendMsg(line)
        local_frame_count += 1
        time.sleep(1)

        if local_frame_count % 10 == 0:
            # Advance chain and counter together
            current_key   = chain(current_key)
            auth_counter += 1

            frame = build_auth_frame(ICAO, current_key, auth_counter)
            IvySendMsg(frame)
            #print(f"[AUTH SENT]  Ci={auth_counter}  "
                  #f"Ki={current_key[:10]}...  frame={frame}")
            time.sleep(1)

        if local_frame_count >= 180:
            break


# ── Ivy callbacks ─────────────────────────────────────────────zxcv─────────────

def on_connect(agent, *args):
    print(f"[IVY]  {agent} connected")

def on_disconnect(agent, *args):
    print(f"[IVY]  {agent} disconnected")


# ── Ivy init ───────────────────────────────────────────────────────────────

IvyInit("Sender", "Sender Ready", 0, on_connect, on_disconnect)
IvyStart("224.255.255.255:2010")

#print(f"\nSender running — 224.255.255.255:2010  |  ICAO: {ICAO}")
#print("Regular frame every 1s, auth frame every 10 regular frames.\n")

time.sleep(5)

while True:
    stream_generator()