from cryptography.hazmat.primitives.asymmetric import rsa

# Accidental quantum-vulnerable key generation
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)