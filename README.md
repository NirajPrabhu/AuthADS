# AuthADS — Authenticated ADS-B for Secure Airspace

> **Airbus Fly Your Ideas 2026** — Round 2 Prototype  
> Niraj Prabhu · Xuan Duong Nguyen · Vũ Anh Đinh  
> ENAC / DSTI School of Engineering

AuthADS is a lightweight, backward-compatible authentication layer for ADS-B (Automatic Dependent Surveillance-Broadcast). It adds cryptographic identity verification to aircraft surveillance without modifying existing ADS-B infrastructure, requiring new spectrum, or breaking legacy receivers.

---

## How it works

AuthADS operates in two layers:

**Pre-flight trust distribution** — Before departure, a trust server generates a unique 256-bit root key (K0) per aircraft, encrypts it with AES-256, signs the package using LMS post-quantum signatures (NIST-approved), and distributes it to authorised ground receivers.

**In-flight authentication** — During flight, aircraft periodically transmit compact 24-bit authentication tags derived from a forward-secure SHA-256 hash chain, packed inside existing ADS-B Extended Squitter messages (TC=27). Ground receivers independently verify tags using only K0 — no network connection needed during flight.

```
Aircraft           Trust Server          Ground Receiver
   |                    |                      |
   |   [pre-flight]     |                      |
   |<── K0 generated ───|                      |
   |                    |── LMS-signed K0 ────>|
   |                    |                      |
   |   [in-flight]      |                      |
   |── ADS-B frames ────────────────────────>  |
   |── AUTH tag (TC=27) ─────────────────────> | verify(K_i, Ci)
   |                    |                      | VALID ✓ / INVALID ✗
```

---

## Repository structure

```
authads/
├── main.py              # START HERE — launches trust server + provisions all K0
├── TS_dynamic.py        # Flask trust server (LMS signing, AES encryption, K0 cache)
├── sender.py            # Aircraft sender launcher (reads K0, runs aircraft script)
├── Reciever.py          # Primary ground receiver (sliding window, attack-aware)
├── 2nd_Receiver.py      # Second receiver — demonstrates cross-FIR handover
├── Att.py               # Attack simulator (spoofing, replay, counter-jump)
│
├── 4840D6.py            # Aircraft 4840D6 sender logic
├── A1B2C3.py            # Aircraft A1B2C3 sender logic
├── C0FFEE.py            # Aircraft C0FFEE sender logic
│
├── ac1.txt              # ADS-B frame stream for 4840D6
├── ac2.txt              # ADS-B frame stream for A1B2C3
├── ac3.txt              # ADS-B frame stream for C0FFEE
├── Attacker.txt         # ADS-B frame stream for attacker
│
├── authads_lms_key.prv  # LMS private key (pre-generated)
├── authads_lms_key.pub  # LMS public key (pre-generated)
│
├── 4840D6.k0            # Provisioned K0 for 4840D6 (written by main.py)
├── A1B2C3.k0            # Provisioned K0 for A1B2C3
└── C0FFEE.k0            # Provisioned K0 for C0FFEE
```

---

## Requirements

### Python version
Python 3.9 or later.

### Dependencies

Install all Python packages:

```bash
pip install flask requests cryptography pyhsslms pyModeS ivy-python
```

> **Note on ivy-python:** The Ivy software bus is an aviation middleware used to simulate ADS-B message exchange between scripts on the same machine or network. It is the communication backbone of this prototype.

| Package | Purpose |
|---|---|
| `flask` | Trust server HTTP API |
| `requests` | HTTP client for K0 provisioning |
| `cryptography` | AES-256 Fernet encryption |
| `pyhsslms` | LMS post-quantum signatures |
| `pyModeS` | ADS-B frame decoding |
| `ivy-python` | Ivy software bus (inter-process ADS-B simulation) |

### Ivy bus setup

The Ivy bus requires a running Ivy daemon. On most systems:

```bash
# macOS (via Homebrew)
brew install ivy

# Linux (Debian/Ubuntu)
sudo apt-get install ivy-bus
# or from source: http://www.eei.cena.fr/products/ivy/

# The prototype uses multicast address: 224.255.255.255:2010
# All scripts on the same machine connect automatically.
# For multi-machine: ensure all machines are on the same subnet.
```

---

## Quick start — single machine demo

All scripts must be in the **same directory** as the `.k0`, `.txt`, and `authads_lms_key.*` files.

### Step 1 — Start the trust server and provision keys

Open a terminal and run:

```bash
python3 main.py
```

This does three things automatically:
1. Starts the LMS-secured trust server on `http://127.0.0.1:5000`
2. Provisions K0 for all three aircraft (4840D6, A1B2C3, C0FFEE)
3. Writes `4840D6.k0`, `A1B2C3.k0`, `C0FFEE.k0` files
4. Stays running — keep this terminal open

Expected output:
```
[MAIN] Starting Trust Server on port 5000...
[MAIN] Trust Server is up.
[MAIN] [4840D6] LMS signature VALID ✓
[MAIN] [4840D6] K0 provisioned: ee93c0f42bf29159...
[MAIN] [A1B2C3] LMS signature VALID ✓
[MAIN] [A1B2C3] K0 provisioned: 3cb13862efa1be94...
[MAIN] [C0FFEE] LMS signature VALID ✓
[MAIN] [C0FFEE] K0 provisioned: 0134e487df2e758b...
```

### Step 2 — Start the receiver

Open a second terminal:

```bash
python3 Reciever.py
```

Expected output:
```
[RECEIVER] Listening on Ivy bus 224.255.255.255:2010
[RECEIVER] Waiting for ADS-B frames...
```

### Step 3 — Start aircraft senders

Open a separate terminal for each aircraft:

```bash
# Terminal 3
python3 sender.py 4840D6

# Terminal 4
python3 sender.py A1B2C3

# Terminal 5
python3 sender.py C0FFEE
```

The receiver will now show a live stream of ADS-B messages and authentication events:

```
[MSG]   8D4840D658C382D690C8AC2863A7
[MSG]   8DA1B2C3202CC371C32CE0576098
[AUTH]  4840D6  | Tag=6B7710 is VALID
[AUTH]  A1B2C3  | Tag=5A04EA is VALID
[AUTH]  C0FFEE  | Tag=D5917F is VALID
```

---

## Cross-FIR handover demo (second receiver)

To simulate an aircraft entering a new receiver's range mid-flight, open an additional terminal **after the senders are already running**:

```bash
python3 2nd_Receiver.py
```

The second receiver will sync immediately to the current counter position and begin verifying — no re-provisioning needed. This demonstrates that K0 pre-positioning enables seamless handover between FIRs without any in-flight key exchange.

---

## Attack demonstrations

The attack script (`Att.py`) demonstrates three attack types. Run it while `main.py` and `Reciever.py` are running.

```bash
# Run all three attacks in sequence
python3 Att.py --attack all

# Or individually:
python3 Att.py --attack spoof        # Ghost aircraft injection with forged tags
python3 Att.py --attack replay       # Capture and re-broadcast legitimate frames
python3 Att.py --attack counterjump  # Send auth frames with far-future counter
```

### What each attack produces in the receiver

**Spoofing** — attacker injects frames for ICAO `BAD123` with randomly forged tags:
```
[AUTH]  BAD123 | Ci=1   | ⚡ UNAUTHENTICATED  tag=B72C80  (no K0 — cannot verify)
```

**Replay** — legitimate frames replayed after the window has advanced:
```
[AUTH]  4840D6 | Ci=3   | ↙ TOO OLD          (base=25) late/lost frame
```

**Counter jump** — auth frame sent with counter far beyond the current window:
```
[AUTH]  BAD123 | Ci=250 | ⚠ TOO FAR AHEAD   (base=12) possible spoof
```

For the replay attack, the script listens for legitimate frames first (default 30 seconds), then re-broadcasts them. Use `--listen 10` to shorten the capture window:

```bash
python3 Att.py --attack replay --listen 10
```

---

## Multi-machine setup

To run the receiver on a different machine (simulating a remote ANSP ground station):

**On the server machine (running main.py):**
```bash
python3 main.py   # trust server stays up on port 5000
```

**On the remote receiver machine:**
1. Copy `authads_lms_key.pub` to the remote machine
2. Run:
```bash
python3 Reciever.py --server <server-ip-address>
```

The remote receiver fetches K0 over HTTP, verifies the LMS signature locally using the pre-distributed public key, and then authenticates aircraft in real time.

**Ensure both machines are on the same network subnet** so the Ivy multicast bus (`224.255.255.255:2010`) is reachable between them.

---

## Key design parameters

| Parameter | Value | Reason |
|---|---|---|
| Authentication tag | 24 bits | Fits within TC=27 ME field; respects 1090 MHz bandwidth |
| Hash function | SHA-256 | Standard, fast, one-way |
| Chain direction | Forward (K_i = H(K_{i-1})) | Past keys irrecoverable from present |
| Trust signature | LMS / HSS | NIST post-quantum standard |
| Sliding window | MAX_JUMP = 20 | Tolerates packet loss; blocks counter-skip attacks |
| Auth interval | Every 10 regular frames | ~45 seconds at 1 frame/4.5s operational rate |
| K0 validity | 24 hours per session | One unique K0 per flight |

---

## Known prototype limitations

- The AES key is currently transmitted in the trust server HTTP response for prototype simplicity. In operational deployment, this transport would use TLS mutual authentication or an existing secure aviation datalink (SWIM/ACARS).
- The CRC field in authentication frames is a placeholder (`576098`). A production implementation would compute the standard 24-bit ADS-B CRC over the frame content.
- The LMS private key is stored as a plain file. A production deployment would use an HSM.

---

## Tested on

- macOS 14 (Apple Silicon), Python 3.11
- Ubuntu 22.04, Python 3.10

---

## Acknowledgements

Developed as part of the Airbus Fly Your Ideas 2026 Challenge.  
ENAC — École Nationale de l'Aviation Civile  
DSTI — School of Engineering
