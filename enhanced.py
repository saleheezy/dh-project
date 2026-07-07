"""
enhanced.py — Enhanced Diffie-Hellman: Elliptic-Curve variant (ECDH).

ENHANCEMENT: replaces classical modular exponentiation over the integers
mod p (cipher.py) with scalar point multiplication on an elliptic curve.
Both rely on a discrete-log-style hardness assumption, but the elliptic
curve group lets us reach equivalent security with a much smaller key
(256-bit curve ~ 3072-bit classical DH security, NIST SP 800-57).

All point arithmetic (addition, doubling, scalar multiplication) is
implemented from scratch below — no external crypto library is used.

Same encrypt(key, plaintext) / decrypt(key, ciphertext) interface as
cipher.py is reused for the actual message encryption once the shared
secret is derived (imported, not reimplemented, since the message cipher
itself was not the object of this enhancement).
"""

import secrets
import hashlib
from cipher import encrypt, decrypt  # re-exported for interface parity

# secp256k1 curve parameters (public, standardized domain parameters).
# P is computed from its well-known closed form (2^256 - 2^32 - 977) rather
# than copied as a long literal, to eliminate any transcription risk.
P = 2**256 - 2**32 - 977
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# Derive GY directly from the curve equation y^2 = x^3 + 7 (mod P) rather than
# hardcoding it, so the base point is guaranteed to be valid and consistent
# with GX and P above (P is prime with P % 4 == 3, so a direct sqrt applies).
GY = pow((GX**3 + A * GX + B) % P, (P + 1) // 4, P)
G = (GX, GY)  # base point

KEY_SIZE_BITS = 256


def _inverse_mod(k: int, mod: int) -> int:
    """Modular inverse of k mod `mod`, via Fermat's little theorem (mod is prime)."""
    return pow(k, mod - 2, mod)


def point_add(p1, p2):
    """Add two points on the elliptic curve y^2 = x^3 + A*x + B (mod P)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None  # point at infinity
    if p1 == p2:
        m = (3 * x1 * x1 + A) * _inverse_mod(2 * y1, P) % P
    else:
        m = (y2 - y1) * _inverse_mod(x2 - x1, P) % P
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)


def point_double(p1):
    """Double a point on the curve (special case of point_add(p1, p1))."""
    return point_add(p1, p1)


def scalar_mult(k: int, point):
    """Compute k * point using the double-and-add algorithm."""
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result


def generate_private_key() -> int:
    """Generate a random private scalar in [1, N-1]."""
    return secrets.randbelow(N - 1) + 1


def compute_public_key(private_key: int):
    """Compute the public point Pub = private_key * G."""
    return scalar_mult(private_key, G)


def compute_shared_secret(their_public, my_private: int) -> bytes:
    """
    Compute the shared point S = my_private * their_public, then hash its
    x-coordinate with SHA-256 to derive a 32-byte symmetric key.
    """
    shared_point = scalar_mult(my_private, their_public)
    x = shared_point[0]
    x_bytes = x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")
    return hashlib.sha256(x_bytes).digest()


if __name__ == "__main__":
    a_priv = generate_private_key()
    b_priv = generate_private_key()
    a_pub = compute_public_key(a_priv)
    b_pub = compute_public_key(b_priv)
    k_a = compute_shared_secret(b_pub, a_priv)
    k_b = compute_shared_secret(a_pub, b_priv)
    assert k_a == k_b, "Shared secrets do not match!"
    msg = b"Hello, Bob! (ECDH)"
    ct = encrypt(k_a, msg)
    pt = decrypt(k_b, ct)
    print("Shared secret matches:", k_a == k_b)
    print("Round-trip message OK:", pt == msg)
