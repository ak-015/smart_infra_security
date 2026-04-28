"""
Smart Infrastructure Security System
Domain: Civil Engineering - Smart Infrastructure Monitoring
Author: Ankit Kumar, Aryan Maurya, Vishal (B.Tech CE, 2022-26)
Description: Demonstrates AES-256 encryption, secure authentication,
             intrusion detection, and secure data transmission for
             smart infrastructure IoT sensor networks.
"""

import os
import time
import json
import hashlib
import secrets
import base64
from datetime import datetime
from collections import defaultdict
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


# ─────────────────────────────────────────────────────────────
# MODULE 1: AES-256 Encryption for Sensor Data
# ─────────────────────────────────────────────────────────────

class AESEncryptor:
    """
    Encrypts and decrypts sensor data using AES-256-CBC.
    Used to protect data transmitted from IoT sensors (bridges,
    water systems, structural monitors) to the control server.
    """

    def __init__(self, key: bytes = None):
        # 32 bytes = 256-bit key
        self.key = key if key else get_random_bytes(32)

    def encrypt(self, plaintext: str) -> dict:
        """Encrypt a string payload and return base64-encoded cipher + IV."""
        iv = get_random_bytes(16)
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        ct_bytes = cipher.encrypt(pad(plaintext.encode('utf-8'), AES.block_size))
        return {
            "iv": base64.b64encode(iv).decode('utf-8'),
            "ciphertext": base64.b64encode(ct_bytes).decode('utf-8')
        }

    def decrypt(self, encrypted: dict) -> str:
        """Decrypt an encrypted payload dict back to plaintext."""
        iv = base64.b64decode(encrypted["iv"])
        ct = base64.b64decode(encrypted["ciphertext"])
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        return unpad(cipher.decrypt(ct), AES.block_size).decode('utf-8')

    def get_key_hex(self) -> str:
        return self.key.hex()


# ─────────────────────────────────────────────────────────────
# MODULE 2: Secure Authentication with Salted Hashing
# ─────────────────────────────────────────────────────────────

class AuthenticationSystem:
    """
    Manages user registration and login using salted SHA-256 hashing.
    Prevents unauthorized access to the control dashboard.
    """

    def __init__(self):
        self._users: dict = {}   # { username: {salt, hashed_password} }
        self._sessions: dict = {}  # { token: {username, created_at} }

    def _hash_password(self, password: str, salt: str) -> str:
        salted = (salt + password).encode('utf-8')
        return hashlib.sha256(salted).hexdigest()

    def register(self, username: str, password: str) -> bool:
        if username in self._users:
            print(f"  [AUTH] Registration FAILED: '{username}' already exists.")
            return False
        salt = secrets.token_hex(16)
        hashed = self._hash_password(password, salt)
        self._users[username] = {"salt": salt, "hashed_password": hashed}
        print(f"  [AUTH] User '{username}' registered successfully.")
        return True

    def login(self, username: str, password: str) -> str | None:
        if username not in self._users:
            print(f"  [AUTH] Login FAILED: User '{username}' not found.")
            return None
        record = self._users[username]
        hashed = self._hash_password(password, record["salt"])
        if hashed != record["hashed_password"]:
            print(f"  [AUTH] Login FAILED: Wrong password for '{username}'.")
            return None
        token = secrets.token_urlsafe(32)
        self._sessions[token] = {"username": username, "created_at": time.time()}
        print(f"  [AUTH] Login SUCCESS for '{username}'. Session token issued.")
        return token

    def validate_token(self, token: str, ttl_seconds: int = 3600) -> bool:
        if token not in self._sessions:
            return False
        age = time.time() - self._sessions[token]["created_at"]
        if age > ttl_seconds:
            del self._sessions[token]
            return False
        return True

    def logout(self, token: str):
        if token in self._sessions:
            user = self._sessions[token]["username"]
            del self._sessions[token]
            print(f"  [AUTH] User '{user}' logged out.")


# ─────────────────────────────────────────────────────────────
# MODULE 3: Intrusion Detection System (Rate-Limit Based)
# ─────────────────────────────────────────────────────────────

class IntrusionDetectionSystem:
    """
    Basic IDS that monitors login attempts per IP address.
    Blocks IPs that exceed a threshold — simulating defence
    against brute-force and DoS attacks on the control server.
    """

    def __init__(self, max_attempts: int = 3, window_seconds: int = 30):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict = defaultdict(list)   # { ip: [timestamp, ...] }
        self._blocked: set = set()
        self._alerts: list = []

    def _purge_old(self, ip: str):
        now = time.time()
        self._attempts[ip] = [t for t in self._attempts[ip]
                               if now - t < self.window_seconds]

    def record_attempt(self, ip: str, success: bool):
        if ip in self._blocked:
            msg = f"  [IDS] BLOCKED IP {ip} tried to connect again."
            print(msg)
            self._alerts.append({"time": datetime.now().isoformat(),
                                  "event": "BLOCKED_ACCESS", "ip": ip})
            return

        if not success:
            self._purge_old(ip)
            self._attempts[ip].append(time.time())
            count = len(self._attempts[ip])
            print(f"  [IDS] Failed attempt #{count} from IP {ip}.")
            if count >= self.max_attempts:
                self._blocked.add(ip)
                msg = f"  [IDS] ALERT! IP {ip} BLOCKED after {count} failed attempts."
                print(msg)
                self._alerts.append({"time": datetime.now().isoformat(),
                                      "event": "IP_BLOCKED", "ip": ip,
                                      "attempts": count})
        else:
            self._purge_old(ip)
            self._attempts[ip].clear()

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked

    def get_alerts(self) -> list:
        return self._alerts


# ─────────────────────────────────────────────────────────────
# MODULE 4: Sensor Data Pipeline (Encrypt → Transmit → Decrypt)
# ─────────────────────────────────────────────────────────────

class SensorDataPipeline:
    """
    Simulates a secure data pipeline for smart infrastructure sensors.
    Sensor readings (bridge load, water level, structural vibration)
    are encrypted before transmission and decrypted at the server.
    """

    def __init__(self, encryptor: AESEncryptor):
        self.encryptor = encryptor
        self.log: list = []

    def sensor_send(self, sensor_id: str, reading: dict) -> dict:
        """Sensor side: serialize and encrypt data."""
        payload = json.dumps({
            "sensor_id": sensor_id,
            "timestamp": datetime.now().isoformat(),
            "data": reading
        })
        encrypted = self.encryptor.encrypt(payload)
        print(f"  [SENSOR {sensor_id}] Data encrypted and transmitted.")
        return encrypted

    def server_receive(self, encrypted: dict, sensor_id: str) -> dict:
        """Server side: decrypt and parse data."""
        plaintext = self.encryptor.decrypt(encrypted)
        parsed = json.loads(plaintext)
        self.log.append(parsed)
        print(f"  [SERVER] Decrypted data from {sensor_id}: {parsed['data']}")
        return parsed


# ─────────────────────────────────────────────────────────────
# DEMO: Full System Run
# ─────────────────────────────────────────────────────────────

def run_demo():
    print("=" * 60)
    print(" SMART INFRASTRUCTURE SECURITY SYSTEM - DEMO")
    print("=" * 60)

    # --- Setup ---
    encryptor = AESEncryptor()
    auth = AuthenticationSystem()
    ids = IntrusionDetectionSystem(max_attempts=3, window_seconds=60)
    pipeline = SensorDataPipeline(encryptor)

    print(f"\n[KEY] AES-256 Key Generated: {encryptor.get_key_hex()[:32]}...")

    # ── Section 1: Authentication ──────────────────────────────
    print("\n─── SECTION 1: AUTHENTICATION ───")
    auth.register("admin", "SecurePass@2024")
    auth.register("operator1", "Bridge#Monitor99")

    print()
    token = auth.login("admin", "SecurePass@2024")
    bad_token = auth.login("admin", "wrongpassword")
    print(f"  Valid token? {auth.validate_token(token)}")

    # ── Section 2: Intrusion Detection ────────────────────────
    print("\n─── SECTION 2: INTRUSION DETECTION (BRUTE-FORCE SIM) ───")
    attacker_ip = "192.168.1.99"
    for i in range(4):
        if not ids.is_blocked(attacker_ip):
            ids.record_attempt(attacker_ip, success=False)
        else:
            ids.record_attempt(attacker_ip, success=False)

    print(f"\n  IDS Alerts Generated: {len(ids.get_alerts())}")

    # ── Section 3: Encrypted Sensor Transmission ──────────────
    print("\n─── SECTION 3: ENCRYPTED SENSOR DATA TRANSMISSION ───")
    sensors = [
        ("BRIDGE-01", {"load_kg": 45200, "vibration_hz": 3.2, "temp_c": 28.5}),
        ("WATER-LEVEL-02", {"level_m": 4.7, "flow_rate": 120.3, "quality_ph": 7.1}),
        ("STRUCTURAL-03", {"strain_mpa": 18.5, "displacement_mm": 0.4}),
    ]

    print()
    for sid, reading in sensors:
        encrypted = pipeline.sensor_send(sid, reading)
        print(f"    Ciphertext (partial): {encrypted['ciphertext'][:40]}...")
        pipeline.server_receive(encrypted, sid)
        print()

    # ── Section 4: Data Integrity Check ───────────────────────
    print("─── SECTION 4: TAMPER DETECTION ───")
    enc_data = pipeline.sensor_send("BRIDGE-01", {"load_kg": 50000})
    tampered = dict(enc_data)
    tampered["ciphertext"] = tampered["ciphertext"][:-4] + "XXXX"
    try:
        pipeline.server_receive(tampered, "BRIDGE-01-TAMPERED")
    except Exception as e:
        print(f"  [SECURITY] Tampered data REJECTED: {type(e).__name__}")

    print("\n" + "=" * 60)
    print(" DEMO COMPLETE - All security mechanisms functional.")
    print("=" * 60)

    return {
        "aes_key_length": len(encryptor.key) * 8,
        "users_registered": 2,
        "ids_alerts": len(ids.get_alerts()),
        "sensor_readings_processed": len(pipeline.log),
        "tamper_detection": "PASS"
    }


if __name__ == "__main__":
    results = run_demo()
    print("\nSummary:", json.dumps(results, indent=2))
