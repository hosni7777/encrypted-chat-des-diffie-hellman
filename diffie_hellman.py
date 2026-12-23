# Diffie-Hellman key exchange
# public = g^private mod p, secret = other_public^private mod p
# then we hash the secret with sha256 to get the 8 byte DES key

import hashlib
import secrets

# 2048-bit prime from RFC 3526 (group 14), a standard and safe choice
PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)

GENERATOR = 2


def create_private_key():
    return secrets.randbelow(PRIME - 3) + 2      # random number between 2 and prime-2


def create_public_key(private_key):
    return pow(GENERATOR, private_key, PRIME)


def calculate_shared_secret(other_public_key, private_key):
    # refuse weird values that would make the secret easy to guess
    if not 1 < other_public_key < PRIME - 1:
        raise ValueError("invalid public key received")
    return pow(other_public_key, private_key, PRIME)


def derive_des_key(shared_secret):
    secret_bytes = shared_secret.to_bytes(256, "big")
    return hashlib.sha256(secret_bytes).digest()[:8]     # DES key = 8 bytes


def security_code(key):
    # A short code made from the key. Two users who see the same code
    # know they have the same key (nobody is in the middle).
    code = hashlib.sha256(b"security code" + key).hexdigest()[:8].upper()
    return code[:4] + " " + code[4:]
