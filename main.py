"""
AuthADS — Trust Server + Provisioner
═════════════════════════════════════
Run this FIRST on the server machine.

What it does:
  1. Starts the LMS-secured Trust Server (Flask on port 5000)
  2. Provisions K0 for every aircraft and writes <ICAO>.k0 files
  3. Stays running so senders can call /trust/<icao> at any time

Then, in separate terminals (or on separate machines), run:
    python3 sender.py 4840D6
    python3 sender.py A1B2C3
    python3 sender.py C0FFEE

And on any machine on the same network run:
    python3 receiver.py                     (this machine)
    python3 receiver.py --server <ip>       (another machine)
"""

import json
import time
import threading
import requests

from cryptography.fernet import Fernet
from pyhsslms import HssLmsPublicKey

# ─────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────

TRUST_SERVER_URL = "http://127.0.0.1:5000"
AIRCRAFT_LIST    = ["4840D6", "A1B2C3", "C0FFEE"]
KEY_NAME         = "authads_lms_key"

# ─────────────────────────────────────────────────────────────
# STEP 1 — START TRUST SERVER IN BACKGROUND THREAD
# ─────────────────────────────────────────────────────────────

def start_trust_server():
    from TS_dynamic import app
    print("[MAIN] Starting Trust Server on port 5000...")
    app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)

trust_thread = threading.Thread(target=start_trust_server, daemon=True)
trust_thread.start()

print("[MAIN] Waiting for Trust Server to come online...")
for _ in range(20):
    try:
        r = requests.get(f"{TRUST_SERVER_URL}/", timeout=2)
        if r.status_code == 200:
            print("[MAIN] Trust Server is up.\n")
            break
    except Exception:
        pass
    time.sleep(0.5)
else:
    print("[MAIN] ERROR: Trust Server did not start. Exiting.")
    exit(1)

# ─────────────────────────────────────────────────────────────
# STEP 2 — PROVISION K0 FOR EVERY AIRCRAFT
# ─────────────────────────────────────────────────────────────

public_key = HssLmsPublicKey(KEY_NAME)

print("[MAIN] Provisioning K0 for all aircraft...\n")

for icao in AIRCRAFT_LIST:

    try:
        response = requests.get(
            f"{TRUST_SERVER_URL}/trust/{icao}",
            timeout=10
        )
        response.raise_for_status()

    except Exception as e:
        print(f"[MAIN] ERROR fetching trust package for {icao}: {e}")
        exit(1)

    data              = response.json()
    encrypted_package = bytes.fromhex(data["encrypted_package"])
    signature         = bytes.fromhex(data["signature"])
    aes_key           = data["aes_key"].encode()

    if not public_key.verify(encrypted_package, signature):
        print(f"[MAIN] LMS signature INVALID for {icao}. Aborting.")
        exit(1)

    print(f"[MAIN] [{icao}] LMS signature VALID ✓")

    cipher    = Fernet(aes_key)
    decrypted = cipher.decrypt(encrypted_package)
    package   = json.loads(decrypted.decode())

    if package["validity_end"] < int(time.time()):
        print(f"[MAIN] Trust package expired for {icao}. Aborting.")
        exit(1)

    k0 = package["k0"]
    print(f"[MAIN] [{icao}] K0 provisioned: {k0[:16]}...")

    with open(f"{icao}.k0", "w") as f:
        f.write(k0)

"""print()
print("[MAIN] ✓ All aircraft provisioned.")
print("[MAIN] K0 files written: 4840D6.k0  A1B2C3.k0  C0FFEE.k0")
print()
print("  ── Start each aircraft in its own terminal ──")
print("     python3 sender.py 4840D6")
print("     python3 sender.py A1B2C3")
print("     python3 sender.py C0FFEE")
print()
print("  ── Start receiver (this machine or any on the network) ──")
print("     python3 receiver.py")
print("     python3 receiver.py --server <trust-server-ip>")
print()
print("[MAIN] Trust Server running. Press Ctrl+C to stop.\n")"""

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("\n[MAIN] Trust Server stopped.")
