import json
import time
import secrets
import os

from flask import Flask, jsonify
from cryptography.fernet import Fernet
from pyhsslms import HssLmsPrivateKey, HssLmsPublicKey

# ─────────────────────────────────────────────────────────────
# AUTHADS TRUST SERVER
#
# Simulates:
#   • Dynamic K0 generation
#   • AES encrypted provisioning
#   • LMS post-quantum signatures
#   • Aviation trust distribution
# ─────────────────────────────────────────────────────────────

app = Flask(__name__)

# ─────────────────────────────────────────────────────────────
# AES KEY
# Used for encrypted trust-package transport
# ─────────────────────────────────────────────────────────────

AES_KEY = Fernet.generate_key()
cipher = Fernet(AES_KEY)

# ─────────────────────────────────────────────────────────────
# LMS KEY MANAGEMENT
# ─────────────────────────────────────────────────────────────

KEY_NAME = "authads_lms_key"

if os.path.exists(KEY_NAME + ".prv"):

    print("[INFO] Existing LMS key found")

    lms_private_key = HssLmsPrivateKey(KEY_NAME)

else:

    print("[INFO] Generating new LMS keypair")

    lms_private_key = HssLmsPrivateKey.genkey(KEY_NAME)

lms_public_key = HssLmsPublicKey(KEY_NAME)

print("[INFO] LMS public key loaded")

# ─────────────────────────────────────────────────────────────
# AUTHORIZED AIRCRAFT REGISTRY
# ─────────────────────────────────────────────────────────────

authorized_aircraft = [
    "4840D6",
    "A1B2C3",
    "C0FFEE"
]

# ─────────────────────────────────────────────────────────────
# K0 CACHE
# Ensures the same ICAO always gets the same K0 for the lifetime
# of this server process. Without this, every /trust/<icao> call
# generates a fresh K0, so the sender and receiver end up with
# different keys and all tags fail.
# ─────────────────────────────────────────────────────────────

k0_cache = {}   # { icao: k0_hex_string }

# ─────────────────────────────────────────────────────────────
# CREATE TRUST PACKAGE
# ─────────────────────────────────────────────────────────────

def create_trust_package(icao):

    if icao not in authorized_aircraft:
        return None

    # Return cached K0 if already provisioned, otherwise generate once
    if icao in k0_cache:
        k0 = k0_cache[icao]
    else:
        k0 = secrets.token_hex(32)
        k0_cache[icao] = k0

    package = {
        "icao": icao,
        "flight_id": f"FLT-{icao}",
        "k0": k0,
        "validity_start": int(time.time()),
        "validity_end": int(time.time()) + 86400
    }

    return package

# ─────────────────────────────────────────────────────────────
# ENCRYPT PACKAGE
# ─────────────────────────────────────────────────────────────

def encrypt_package(package):

    package_json = json.dumps(package)

    encrypted_package = cipher.encrypt(
        package_json.encode()
    )

    return encrypted_package

# ─────────────────────────────────────────────────────────────
# LMS SIGNATURE
# ─────────────────────────────────────────────────────────────

def sign_package(encrypted_package):

    signature = lms_private_key.sign(
        encrypted_package
    )

    return signature

# ─────────────────────────────────────────────────────────────
# TRUST DISTRIBUTION ENDPOINT
# ─────────────────────────────────────────────────────────────

@app.route("/trust/<icao>", methods=["GET"])
def distribute_trust(icao):

    icao = icao.strip().upper()

    print(f"[REQUEST] {icao}")

    package = create_trust_package(icao)

    if package is None:

        return jsonify({
            "status": "error",
            "message": "Unauthorized aircraft"
        }), 403

    # Encrypt trust package
    encrypted_package = encrypt_package(package)

    # Sign encrypted package
    signature = sign_package(encrypted_package)

    response = {
        "status": "success",

        "encrypted_package":
            encrypted_package.hex(),

        "signature":
            signature.hex(),

        # Prototype simplification
        "aes_key":
            AES_KEY.decode()
    }

    print("\n[TRUST PACKAGE GENERATED]")
    print(f"ICAO: {icao}")
    print(f"K0: {package['k0'][:24]}...")
    print("AES encryption complete")
    print("LMS signature generated")
    print("Trust package distributed\n")

    return jsonify(response)

# ─────────────────────────────────────────────────────────────
# ROOT ENDPOINT
# ─────────────────────────────────────────────────────────────

@app.route("/")
def home():

    return jsonify({
        "system": "AuthADS Trust Server",
        "status": "running"
    })

# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":

    print("\nAuthADS Trust Server Running...")
    print("LMS-based secure provisioning enabled.\n")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )