"""
AuthADS — Individual Aircraft Sender
═════════════════════════════════════
Usage:
    python3 sender.py <ICAO>

Examples:
    python3 sender.py 4840D6
    python3 sender.py A1B2C3
    python3 sender.py C0FFEE

Run main.py first to provision K0. Each aircraft runs independently
in its own terminal so you can start/stop them one at a time.
"""

import sys
import builtins
import runpy

# ─────────────────────────────────────────────────────────────
# SENDER SCRIPTS + DATA FILES PER AIRCRAFT
# ─────────────────────────────────────────────────────────────

SENDER_MAP = {
    "4840D6": "4840D6.py",
    "A1B2C3": "A1B2C3.py",
    "C0FFEE": "C0FFEE.py",
}

# ─────────────────────────────────────────────────────────────
# PARSE ARGUMENT
# ─────────────────────────────────────────────────────────────

if len(sys.argv) < 2:
    print("Usage: python3 sender.py <ICAO>")
    print("  Available aircraft:", ", ".join(SENDER_MAP.keys()))
    sys.exit(1)

icao = sys.argv[1].strip().upper()

if icao not in SENDER_MAP:
    print(f"[ERROR] Unknown aircraft: {icao}")
    print(f"  Available: {', '.join(SENDER_MAP.keys())}")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────
# READ PROVISIONED K0
# ─────────────────────────────────────────────────────────────

k0_file = f"{icao}.k0"

try:
    with open(k0_file, "r") as f:
        k0 = f.read().strip()
except FileNotFoundError:
    print(f"[ERROR] K0 file not found: {k0_file}")
    print(f"  Run main.py first to provision keys.")
    sys.exit(1)

print(f"[SENDER] Aircraft : {icao}")
print(f"[SENDER] Script   : {SENDER_MAP[icao]}")
print(f"[SENDER] K0       : {k0[:16]}...")
print(f"[SENDER] Starting Ivy broadcast...\n")

# ─────────────────────────────────────────────────────────────
# PATCH input() SO THE SENDER SCRIPT GETS K0 WITHOUT A PROMPT
# ─────────────────────────────────────────────────────────────

_real_input = builtins.input
builtins.input = lambda *a, **kw: k0

# ─────────────────────────────────────────────────────────────
# RUN THE AIRCRAFT SENDER SCRIPT
# ─────────────────────────────────────────────────────────────

try:
    runpy.run_path(SENDER_MAP[icao], run_name="__main__")
except KeyboardInterrupt:
    print(f"\n[SENDER] {icao} stopped.")
finally:
    builtins.input = _real_input
