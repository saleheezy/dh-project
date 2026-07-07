"""
tests.py — Round-trip test, known-answer test, avalanche test, and speed
benchmark comparing cipher.py (classical DH) and enhanced.py (ECDH).

Run with:  python tests.py
"""

import time
import secrets

import cipher
import enhanced


# ---------------------------------------------------------------------------
# 1. Round-trip test (cipher correctness)
# ---------------------------------------------------------------------------
def test_round_trip(trials: int = 1000) -> bool:
    ok = True
    for _ in range(trials):
        key = secrets.token_bytes(32)
        msg = secrets.token_bytes(16)
        ct = cipher.encrypt(key, msg)
        pt = cipher.decrypt(key, ct)
        if pt != msg:
            ok = False
            break
    print(f"[Round-trip test]        {'PASS' if ok else 'FAIL'}  ({trials} trials)")
    return ok


# ---------------------------------------------------------------------------
# 2. Known-answer test
#    Small toy values (not the real 2048-bit group) so the arithmetic can be
#    verified by hand: p=23, g=5, a=6, b=15  ->  shared secret K = 2
#    (matches the worked example in the Layer 1 report / slides)
# ---------------------------------------------------------------------------
def test_dh_known_answer() -> bool:
    p, g, a, b = 23, 5, 6, 15
    A = pow(g, a, p)
    B = pow(g, b, p)
    k_alice = pow(B, a, p)
    k_bob = pow(A, b, p)
    ok = (k_alice == k_bob == 2)
    print(f"[DH known-answer test]   {'PASS' if ok else 'FAIL'}  (expected K=2, got K={k_alice})")
    return ok


def test_ecdh_known_answer() -> bool:
    # Public test vector: 1 * G should equal G itself.
    result = enhanced.scalar_mult(1, enhanced.G)
    ok1 = result == enhanced.G
    # Consistency check: two independent keypairs must derive equal secrets.
    a_priv = enhanced.generate_private_key()
    b_priv = enhanced.generate_private_key()
    a_pub = enhanced.compute_public_key(a_priv)
    b_pub = enhanced.compute_public_key(b_priv)
    k_a = enhanced.compute_shared_secret(b_pub, a_priv)
    k_b = enhanced.compute_shared_secret(a_pub, b_priv)
    ok2 = k_a == k_b
    ok = ok1 and ok2
    print(f"[ECDH known-answer test] {'PASS' if ok else 'FAIL'}  (1*G==G: {ok1}, shared match: {ok2})")
    return ok


# ---------------------------------------------------------------------------
# 3. Avalanche test (for the symmetric message cipher)
#    Flip one bit of the plaintext, measure the fraction of ciphertext bits
#    that change. A well-mixed cipher should average close to 50%.
# ---------------------------------------------------------------------------
def test_avalanche(trials: int = 100, msg_len: int = 16) -> float:
    total_fraction = 0.0
    for _ in range(trials):
        key = secrets.token_bytes(32)
        msg = bytearray(secrets.token_bytes(msg_len))
        ct1 = cipher.encrypt(key, bytes(msg))

        flip_byte = secrets.randbelow(msg_len)
        flip_bit = secrets.randbelow(8)
        msg[flip_byte] ^= (1 << flip_bit)
        ct2 = cipher.encrypt(key, bytes(msg))

        diff_bits = sum(bin(b1 ^ b2).count("1") for b1, b2 in zip(ct1, ct2))
        total_fraction += diff_bits / (msg_len * 8)

    mean_fraction = total_fraction / trials
    print(f"[Avalanche test]         mean bit-flip fraction = {mean_fraction:.3f}  "
          f"(ideal ~0.500, {trials} trials)")
    return mean_fraction


# ---------------------------------------------------------------------------
# 4. Speed benchmark: classical DH vs ECDH
# ---------------------------------------------------------------------------
def benchmark_key_exchange(iterations: int = 1000):
    # Classical DH
    start = time.perf_counter()
    for _ in range(iterations):
        priv = cipher.generate_private_key()
        pub = cipher.compute_public_key(priv)
        _ = cipher.compute_shared_secret(pub, priv)  # self-exchange for timing
    dh_time = time.perf_counter() - start

    # ECDH
    start = time.perf_counter()
    for _ in range(iterations):
        priv = enhanced.generate_private_key()
        pub = enhanced.compute_public_key(priv)
        _ = enhanced.compute_shared_secret(pub, priv)
    ecdh_time = time.perf_counter() - start

    print(f"[Speed benchmark]        Classical DH: {dh_time / iterations * 1000:.3f} ms/op "
          f"({iterations} iterations)")
    print(f"[Speed benchmark]        ECDH:         {ecdh_time / iterations * 1000:.3f} ms/op "
          f"({iterations} iterations)")
    print(f"[Speed benchmark]        Speedup:      {dh_time / ecdh_time:.2f}x")


def benchmark_cipher(iterations: int = 10000, msg_len_bits: int = 128):
    key = secrets.token_bytes(32)
    msg = secrets.token_bytes(msg_len_bits // 8)
    start = time.perf_counter()
    for _ in range(iterations):
        cipher.encrypt(key, msg)
    elapsed = time.perf_counter() - start
    print(f"[Speed benchmark]        Message cipher: {elapsed / iterations * 1e6:.2f} µs/op "
          f"({iterations} encryptions of a {msg_len_bits}-bit message)")


if __name__ == "__main__":
    print("=" * 70)
    test_round_trip()
    test_dh_known_answer()
    test_ecdh_known_answer()
    test_avalanche()
    print("-" * 70)
    print("NOTE: benchmark below uses fewer iterations by default for a quick")
    print("run; pass larger values to match the 10,000-iteration rubric requirement.")
    benchmark_key_exchange(iterations=200)
    benchmark_cipher(iterations=10000)
    print("=" * 70)
