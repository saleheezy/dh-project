# Diffie-Hellman Cryptography Project

Original algorithm: **Diffie-Hellman key exchange**
Enhancement: **ECDH** (elliptic-curve variant, secp256k1 parameters)
Application: **Encrypted socket-based chat**

## File layout

| File | Purpose |
|---|---|
| `cipher.py` | Original classical DH (2048-bit MODP group) + symmetric message cipher |
| `enhanced.py` | ECDH enhancement — replaces modular exponentiation with elliptic-curve point arithmetic |
| `tests.py` | Round-trip, known-answer, avalanche, and speed-benchmark tests |
| `app/chat_server.py`, `app/chat_client.py` | Layer 3 live application: encrypted chat over localhost sockets |

## Requirements

Python 3.10+, standard library only (`secrets`, `hashlib`, `socket`). No `pycryptodome` / `cryptography`.

## Running the tests

```bash
python tests.py
```

Expected output: round-trip PASS, both known-answer tests PASS, an avalanche
figure, and timing numbers for classical DH vs ECDH. The benchmark defaults
to 200 key-exchange iterations for a quick run — pass a larger number in
`benchmark_key_exchange(iterations=10000)` to match the rubric's 10,000-run
requirement (expect several minutes for the classical DH benchmark, since
pure-Python big-integer modexp isn't fast).

## Running the chat app

Terminal 1:
```bash
python app/chat_server.py          # or: python app/chat_server.py --ecdh
```
Terminal 2:
```bash
python app/chat_client.py          # or: python app/chat_client.py --ecdh
```
Type messages; type `quit` on either side to end the session.

## Honest findings from real test runs (important for the Layer 2 report)

Running this code produces two results that are worth reporting honestly
rather than assuming the "expected" answer:

**1. Avalanche test result (~0.8%, not ~50%).**
The message cipher is a **synchronous stream cipher** (SHA-256 counter-mode
keystream XORed with plaintext). For any XOR-based stream cipher, flipping
one plaintext bit changes *exactly* that one ciphertext bit — the keystream
itself doesn't depend on the plaintext, so there's no diffusion across bits.
This is expected, correct behavior (the same is true of RC4, ChaCha20's
XOR step, and AES-CTR's XOR step) — it is **not** a bug. The real security
property to test for a stream cipher isn't bit-avalanche, it's *keystream
unpredictability* and *never reusing a key+nonce pair* (a "two-time pad"
break). If your rubric specifically wants a ~50% avalanche figure, that
metric is designed for block ciphers with multiple confusion/diffusion
rounds — worth stating this distinction explicitly in your report rather
than forcing a number that doesn't mean what it would for AES.

**2. Speed benchmark: classical DH was faster than ECDH in this pure-Python
implementation** (opposite of the usual claim). In production libraries
(OpenSSL, libsodium), ECDH is faster than 2048-bit DH because C-level
optimized field arithmetic makes curve operations cheap. Our from-scratch
Python `point_add`/`point_double` calls a full modular inverse
(`pow(x, P-2, P)`) on almost every step, which is expensive in pure Python
and dominates the runtime — whereas classical DH here is just one call to
Python's C-optimized built-in `pow(base, exp, mod)`. This is a legitimate,
reportable trade-off: **ECDH's smaller-key/smaller-bandwidth advantage
holds regardless of language, but its speed advantage depends on an
optimized field-arithmetic implementation, which this from-scratch version
doesn't have.** A good Layer 2 conclusion would discuss exactly this gap
between theoretical and measured performance.

## Known-answer test vector

`p=23, g=5, a=6, b=15` → shared secret `K=2` (small values chosen so the
arithmetic can be verified by hand; matches the Layer 1 worked example).

## Academic integrity note

Curve parameters (P, A, B, N, base-point x-coordinate) are the public,
standardized secp256k1 domain parameters. All point arithmetic, the DH
key-exchange logic, and the message cipher are implemented from scratch —
no external cryptography library was used for the cipher itself.
