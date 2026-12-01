# pqc-cbom-gate

Automated **Cryptographic Bill of Materials (CBOM)** scanner and **Post-Quantum Cryptography (PQC)** CI/CD policy gate built with pure Python and GitHub Actions.

## What It Does
- **Certificate Inspection:** Scans `.crt` and `.pem` files for quantum-vulnerable algorithms (`RSA`, `ECC`, `DSA`).
- **Source Code (SAST) Scanning:** Scans `.py` files for quantum-vulnerable key-generation calls before certificates are even created.
- **CycloneDX 1.6 CBOM Generation:** Exports a machine-readable `cbom.json` report with NIST quantum security levels and uploads it as a GitHub Actions artifact.
- **CI/CD Policy Enforcement:** Automatically blocks merges/pushes (`exit 1`) when quantum-vulnerable cryptography is detected.

## Quick Start
```bash
pip install -r requirements.txt
python gate/cbom_scanner.py