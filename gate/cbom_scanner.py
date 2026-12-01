import json
import os
import sys
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec

TARGET_DIR = "app"
CBOM_OUTPUT = "cbom.json"

# Algorithms broken by Shor's algorithm on a quantum computer
VULNERABLE_ALGORITHMS = {"RSA", "ECC"}


def inspect_certificate(filepath):
    with open(filepath, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())

    pub_key = cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey):
        algo = "RSA"
        key_size = pub_key.key_size
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        algo = "ECC"
        key_size = pub_key.key_size
    else:
        algo = type(pub_key).__name__
        key_size = "Unknown"

    is_vulnerable = algo in VULNERABLE_ALGORITHMS

    return {
        "file": filepath,
        "type": "X.509 Certificate",
        "subject": cert.subject.rfc4514_string(),
        "algorithm": algo,
        "key_size": key_size,
        "signature_hash": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "Unknown",
        "quantum_vulnerable": is_vulnerable,
        "pqc_recommendation": "Migrate to ML-DSA / ML-KEM (NIST PQC)" if is_vulnerable else "Compliant",
    }


def main():
    assets = []
    for root, _, files in os.walk(TARGET_DIR):
        for file in files:
            if file.endswith((".crt", ".pem")):
                full_path = os.path.join(root, file)
                assets.append(inspect_certificate(full_path))

    cbom = {
        "bomFormat": "CBOM-Lite",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target_directory": TARGET_DIR,
        "crypto_assets": assets,
    }

    with open(CBOM_OUTPUT, "w") as f:
        json.dump(cbom, f, indent=2)

    print(f"\n=== CBOM Generated: {CBOM_OUTPUT} ===")
    vulnerable_count = 0

    for asset in assets:
        status = "FAIL (Quantum-Vulnerable)" if asset["quantum_vulnerable"] else "PASS"
        print(f"- {asset['file']} | {asset['algorithm']}-{asset['key_size']} | {status}")
        if asset["quantum_vulnerable"]:
            vulnerable_count += 1

    print("\n=== PQC Policy Gate Result ===")
    if vulnerable_count > 0:
        print(f"GATE BLOCKED: Found {vulnerable_count} quantum-vulnerable asset(s). Fix before merging.")
        sys.exit(1)
    else:
        print("GATE PASSED: No quantum-vulnerable certificates detected.")
        sys.exit(0)


if __name__ == "__main__":
    main()