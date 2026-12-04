"""
Streaming Ed25519 signature verification for large messages.

PyCA's Ed25519PublicKey.verify requires the whole message contiguous
in memory. On a memory-constrained process (the iOS network extension
runs under a ~50 MB jetsam ceiling) concatenating a multi-megabyte
signed message just to verify it costs a full payload-sized copy.
Ed25519 verification touches the message only through the hash
h = SHA-512(R || A || M); everything else is constant-size point
arithmetic, so the message can arrive as an iterable of byte chunks
and be hashed incrementally.

This module implements the verification equation s*B == R + h*A from
RFC 8032 (the reference formulas, verbatim) in pure Python. It is
intended for the large-payload path only - small messages should keep
using the audited backend - and its behaviour is pinned to the RFC
8032 test vectors and to differential agreement with the backend
verifier in the test suite.
"""

import hashlib

q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, q - 2, q)) % q
_sqrt_m1 = pow(2, (q - 1) // 4, q)


def _point_add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % q
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % q
    C = 2 * P[3] * Q[3] * d % q
    D = 2 * P[2] * Q[2] % q
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % q, G * H % q, F * G % q, E * H % q)


def _point_mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _point_add(Q, P)
        P = _point_add(P, P)
        s >>= 1
    return Q


def _point_equal(P, Q):
    if (P[0] * Q[2] - Q[0] * P[2]) % q != 0:
        return False
    if (P[1] * Q[2] - Q[1] * P[2]) % q != 0:
        return False
    return True


def _point_recover_x(y, sign):
    if y >= q:
        return False
    x2 = (y * y - 1) * pow(d * y * y + 1, q - 2, q) % q
    if x2 < 0:
        return False
    x = pow(x2, (q + 3) // 8, q)
    if (x * x - x2) % q != 0:
        x = x * _sqrt_m1 % q
        if (x * x - x2) % q != 0:
            return False
    if x == 0 and sign:
        return False  # x == 0 with sign bit set is a non-canonical encoding
    if (x & 1) != sign:
        x = q - x
    return x


def _point_decompress(b):
    if len(b) != 32:
        return False
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _point_recover_x(y, sign)
    if x is False:
        return False
    return (x, y, 1, x * y % q)


_By = 4 * pow(5, q - 2, q) % q
_Bx = _point_recover_x(_By, 0)
B = (_Bx, _By, 1, _Bx * _By % q)


def verify_streamed(public_key, signature, chunks):
    """
    Verify an Ed25519 ``signature`` (64 bytes) over the concatenation
    of ``chunks`` (an iterable of byte buffers) without materialising
    the message. Returns True only if the signature is valid under
    ``public_key`` (32 raw bytes); any malformed input returns False.
    """
    try:
        if len(signature) != 64 or len(public_key) != 32:
            return False
        R = _point_decompress(signature[0:32])
        if R is False:
            return False
        s = int.from_bytes(signature[32:64], "little")
        if s >= L:
            return False
        A = _point_decompress(public_key)
        if A is False:
            return False
        hasher = hashlib.sha512()
        hasher.update(signature[0:32])
        hasher.update(public_key)
        for chunk in chunks:
            hasher.update(chunk)
        h = int.from_bytes(hasher.digest(), "little")
        return _point_equal(_point_mul(s, B), _point_add(R, _point_mul(h, A)))
    except Exception:
        return False
