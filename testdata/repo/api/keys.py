import hashlib
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519

def new_signing_key():
    return ec.generate_private_key(ec.SECP256R1())

def new_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)

def node_id(b):
    return hashlib.md5(b).hexdigest()

ED = ed25519.Ed25519PrivateKey.generate()
