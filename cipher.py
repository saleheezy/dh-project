"""
cipher.py — Classical Diffie-Hellman key exchange + symmetric message cipher.

This is the ORIGINAL (unmodified) implementation, used as the baseline
for the Layer 2 enhancement comparison against enhanced.py (ECDH).

Key exchange:
    Uses modular exponentiation over a 2048-bit safe prime (RFC 3526 Group 14).
    Security rests on the hardness of the Discrete Logarithm Problem (DLP).

Message cipher:
    Once a shared secret is derived, it is hashed with SHA-256 into a 32-byte
    symmetric key. Messages are then encrypted with a simple SHA-256
    counter-mode keystream cipher (a stream cipher built from scratch on top
    of the hashlib primitive — not a full external crypto library).
"""

import secrets
import hashlib

# RFC 3526 Group 14: a public, standardized 2048-bit MODP safe prime.
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
G = 2  # standard generator for this group

KEY_SIZE_BITS = P.bit_length()  # 2048


def generate_private_key() -> int:
    """Generate a random private DH exponent a in the range [2, P-2]."""
    return secrets.randbelow(P - 3) + 2


def compute_public_key(private_key: int) -> int:
    """Compute the public value A = g^private_key mod p."""
    return pow(G, private_key, P)


def compute_shared_secret(their_public: int, my_private: int) -> bytes:
    """
    Compute the raw shared secret K = their_public^my_private mod p,
    then hash it with SHA-256 to derive a fixed-length 32-byte symmetric key.
    """
    shared_int = pow(their_public, my_private, P)
    shared_bytes = shared_int.to_bytes((shared_int.bit_length() + 7) // 8 or 1, "big")
    return hashlib.sha256(shared_bytes).digest()


def _keystream(key: bytes, length: int) -> bytes:
    """
    Generate a pseudorandom keystream of `length` bytes from `key` using
    SHA-256 in counter mode: KS = SHA256(key || counter) for counter = 0, 1, 2, ...
    """
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:length])


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt plaintext by XOR-ing it with a SHA-256-derived keystream.

    Parameters:
        key (bytes): 32-byte symmetric key (typically from compute_shared_secret).
        plaintext (bytes): the message to encrypt.

    Returns:
        bytes: ciphertext of the same length as plaintext.
    """
    ks = _keystream(key, len(plaintext))
    return bytes(p ^ k for p, k in zip(plaintext, ks))


def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt ciphertext produced by encrypt(). XOR stream ciphers are
    symmetric, so decryption is the identical operation.

    Parameters:
        key (bytes): 32-byte symmetric key.
        ciphertext (bytes): the encrypted message.

    Returns:
        bytes: the original plaintext.
    """
    return encrypt(key, ciphertext)


if __name__ == "__main__":
    # quick manual sanity check
    a_priv = generate_private_key()
    b_priv = generate_private_key()
    a_pub = compute_public_key(a_priv)
    b_pub = compute_public_key(b_priv)
    k_a = compute_shared_secret(b_pub, a_priv)
    k_b = compute_shared_secret(a_pub, b_priv)
    assert k_a == k_b, "Shared secrets do not match!"
    msg = b"Hello, Bob!"
    ct = encrypt(k_a, msg)
    pt = decrypt(k_b, ct)
    print("Shared secret matches:", k_a == k_b)
    print("Round-trip message OK:", pt == msg)
