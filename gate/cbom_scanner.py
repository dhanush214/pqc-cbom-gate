import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa, ec

TARGET_DIR = "app"
CBOM_OUTPUT = "cbom.json"
VULNERABLE_ALGORITHMS = {"RSA", "ECC", "DSA"}

# Regex patterns to catch quantum-vulnerable crypto in Python source code
SAST_PATTERNS = [
    ("RSA", r"rsa\.generate_private_key"),
    ("ECC", r"ec\.generate_private_key"),
    ("DSA", r"dsa\.generate_private_key"),
]


def inspect_certificate(filepath):
    with open(filepath, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())

    pub_key = cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey):
        algo, key_size = "RSA", pub_key.key_size
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        algo, key_size = "ECC", pub_key.key_size
    else:
        algo, key_size = type(pub_key).__name__, "Unknown"

    is_vulnerable = algo in VULNERABLE_ALGORITHMS
    return {
        "type": "cryptographic-asset",
        "name": f"{algo}-{key_size} Certificate",
        "bom-ref": str(uuid.uuid4()),
        "cryptoProperties": {
            "assetType": "certificate",
            "algorithmProperties": {
                "primitive": "pke" if algo == "RSA" else "signature",
                "classicalSecurityLevel": 112 if key_size == 2048 else 128,
                "nistQuantumSecurityLevel": 0 if is_vulnerable else 3,
            },
        },
        "properties": [
            {"name": "source_file", "value": filepath},
            {"name": "algorithm", "value": f"{algo}-{key_size}"},
            {"name": "quantum_vulnerable", "value": str(is_vulnerable).lower()},
        ],
    }


def inspect_python_source(filepath):
    findings = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line_num, line in enumerate(f, start=1):
            for algo, pattern in SAST_PATTERNS:
                if re.search(pattern, line):
                    findings.append({
                        "type": "cryptographic-asset",
                        "name": f"{algo} Source Code Usage",
                        "bom-ref": str(uuid.uuid4()),
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "key-generation",
                                "nistQuantumSecurityLevel": 0,
                            },
                        },
                        "properties": [
                            {"name": "source_file", "value": f"{filepath}:{line_num}"},
                            {"name": "algorithm", "value": algo},
                            {"name": "quantum_vulnerable", "value": "true"},
                        ],
                    })
    return findings


def main():
    components = []
    for root, _, files in os.walk(TARGET_DIR):
        for file in files:
            full_path = os.path.join(root, file)
            if file.endswith((".crt", ".pem")):
                components.append(inspect_certificate(full_path))
            elif file.endswith(".py"):
                components.extend(inspect_python_source(full_path))

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"name": "pqc-cbom-gate-target", "type": "application"},
        },
        "components": components,
    }

    with open(CBOM_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(cbom, f, indent=2)

    print(f"\n=== CycloneDX 1.6 CBOM Generated: {CBOM_OUTPUT} ===")
    vulnerable_count = 0

    for comp in components:
        props = {p["name"]: p["value"] for p in comp["properties"]}
        is_vuln = props["quantum_vulnerable"] == "true"
        status = "FAIL (Quantum-Vulnerable)" if is_vuln else "PASS"
        print(f"- {props['source_file']} | {props['algorithm']} | {status}")
        if is_vuln:
            vulnerable_count += 1

    print("\n=== PQC Policy Gate Result ===")
    if vulnerable_count > 0:
        print(f"GATE BLOCKED: Found {vulnerable_count} quantum-vulnerable asset(s).")
        sys.exit(1)
    else:
        print("GATE PASSED: No quantum-vulnerable certificates or source code detected.")
        sys.exit(0)


if __name__ == "__main__":
    main()