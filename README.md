# Smart Infrastructure Security System
### Information Security Assignment | Civil Engineering Department

> **Domain:** Smart Infrastructure Monitoring (IoT Sensor Networks in Bridges, Water Systems, and Structural Health Monitoring)

---

## Overview

This project identifies and mitigates real-world security threats in Civil Engineering's smart infrastructure domain. Modern civil infrastructure increasingly relies on IoT sensor networks for structural health monitoring, water-level sensing, and bridge load analysis. These systems are highly vulnerable to cyberattacks.

This implementation demonstrates **four core security mechanisms**:

| # | Mechanism | Threat Addressed |
|---|-----------|-----------------|
| 1 | AES-256 Encryption | Data Interception / Eavesdropping |
| 2 | Salted Password Hashing + JWT-style Tokens | Unauthorized Access / Weak Auth |
| 3 | Rate-Based Intrusion Detection System (IDS) | Brute-Force / DoS Attacks |
| 4 | Tamper Detection via Cipher Integrity | Data Manipulation / Man-in-the-Middle |

---

## Security Threats Identified

1. **Unauthorized Access** — Attackers log into the infrastructure control dashboard.
2. **Data Interception** — Sensor readings (bridge load, water level) are sniffed over the network.
3. **Weak Authentication** — Default/plain-text passwords on IoT sensor gateways.
4. **DoS / Brute-Force Attacks** — Flooding login endpoints to lock out operators.
5. **Data Tampering** — Altering sensor data in transit to trigger false alarms or hide damage.

---

## Project Structure

```
smart_infra_security/
│
├── src/
│   └── security_system.py     # Main implementation (all 4 modules)
│
├── docs/
│   └── report.pdf             # Full assignment report
│
├── screenshots/               # Output screenshots for report
│
├── requirements.txt           # Python dependencies
└── README.md                  # This file
```

---

## Installation

### Prerequisites
- Python 3.10+
- pip

### Steps

```bash
# Clone the repository
git clone https://github.com/<your-username>/smart-infra-security.git
cd smart-infra-security

# Install dependencies
pip install -r requirements.txt

# Run the demo
python src/security_system.py
```

---

## Dependencies

```
pycryptodome==3.20.0
```

Install with:
```bash
pip install pycryptodome
```

---

## Implementation Details

### Module 1 — AES-256 Encryption (`AESEncryptor`)
- Uses **AES-256-CBC** mode with a random 32-byte key
- Each message gets a fresh random **IV (Initialization Vector)**
- Sensor payload is JSON-serialized before encryption
- Output is base64-encoded for safe transmission

### Module 2 — Secure Authentication (`AuthenticationSystem`)
- Passwords are never stored in plaintext
- Each password gets a unique **16-byte salt** (prevents rainbow table attacks)
- Uses **SHA-256** hashing: `hash(salt + password)`
- Session tokens are generated with `secrets.token_urlsafe(32)` (cryptographically secure)
- Tokens expire after configurable TTL (default: 1 hour)

### Module 3 — Intrusion Detection (`IntrusionDetectionSystem`)
- Tracks failed login attempts per **IP address** in a sliding time window
- Automatically **blocks IPs** that exceed the threshold (default: 3 attempts / 30 sec)
- Generates structured **alert logs** with timestamps and events
- Simulates real-world IDS behaviour used in SCADA/industrial control systems

### Module 4 — Tamper Detection
- Any modification to the encrypted ciphertext causes AES unpadding to fail
- Server raises a `ValueError` and rejects the corrupted packet
- Prevents **man-in-the-middle (MITM)** data manipulation attacks

---

## Sample Output

```
============================================================
 SMART INFRASTRUCTURE SECURITY SYSTEM - DEMO
============================================================

[KEY] AES-256 Key Generated: 5ca75fa0116d1409a251cb1a877da336...

─── SECTION 1: AUTHENTICATION ───
  [AUTH] User 'admin' registered successfully.
  [AUTH] Login SUCCESS for 'admin'. Session token issued.
  [AUTH] Login FAILED: Wrong password for 'admin'.

─── SECTION 2: INTRUSION DETECTION ───
  [IDS] Failed attempt #1 from IP 192.168.1.99.
  [IDS] Failed attempt #3 from IP 192.168.1.99.
  [IDS] ALERT! IP 192.168.1.99 BLOCKED after 3 failed attempts.

─── SECTION 3: ENCRYPTED SENSOR DATA ───
  [SENSOR BRIDGE-01] Data encrypted and transmitted.
  [SERVER] Decrypted data from BRIDGE-01: {'load_kg': 45200, 'vibration_hz': 3.2}

─── SECTION 4: TAMPER DETECTION ───
  [SECURITY] Tampered data REJECTED: ValueError
```

---

## Security Concepts Applied

| Concept | Standard / Reference |
|---------|---------------------|
| Symmetric Encryption | AES-256 (NIST FIPS 197) |
| Password Hashing | SHA-256 with Salt |
| Secure Token Generation | CSPRNG via Python `secrets` |
| Intrusion Detection | Rate-limiting + IP blocking |
| Data Integrity | AES CBC padding verification |

---

## Author

**Ankit Kumar, Aryan Maurya, Vishal**
Civil Engineering Department  
NIT Kurukshetra 
Information Security Course Assignment — 2025-26

---

## License

This project is submitted as academic coursework. All rights reserved by the author.
