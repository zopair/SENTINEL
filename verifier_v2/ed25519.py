"""Ed25519, written for this verifier from RFC 8032.

The point of a second implementation is to disagree with the first when the
first is wrong, so this file shares no code with it. It is checked against the
RFC 8032 test vectors in ``tests/test_verifier_v2.py``.
"""
from __future__ import annotations

import hashlib

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _add(p, q):
    """Extended-coordinate point addition (X, Y, Z, T)."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _double(p):
    return _add(p, p)


def _scalar_mult(scalar: int, point):
    result = (0, 1, 1, 0)
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_BY = 4 * pow(5, P - 2, P) % P
_BX = _recover_x(_BY, 0)
BASE = (_BX, _BY, 1, _BX * _BY % P)


def _encode(point) -> bytes:
    x, y, z, _t = point
    zinv = pow(z, P - 2, P)
    x, y = x * zinv % P, y * zinv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decode(data: bytes):
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def _hash_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def public_key(secret: bytes) -> bytes:
    if len(secret) != 32:
        raise ValueError("an Ed25519 secret is 32 bytes")
    digest = hashlib.sha512(secret).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return _encode(_scalar_mult(scalar, BASE))


def sign(message: bytes, secret: bytes) -> bytes:
    digest = hashlib.sha512(secret).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    prefix = digest[32:]
    public = _encode(_scalar_mult(scalar, BASE))
    r = _hash_int(prefix + message) % Q
    big_r = _encode(_scalar_mult(r, BASE))
    k = _hash_int(big_r + public + message) % Q
    s = (r + k * scalar) % Q
    return big_r + int.to_bytes(s, 32, "little")


_IDENTITY = (0, 1, 1, 0)


def _is_small_order(point) -> bool:
    """Whether a point is in the small-order subgroup, the identity included.

    Eight times any point of order 1, 2, 4 or 8 is the identity. A verifier that accepts such a
    point accepts a key nobody holds: with A = identity, R + kA = R for every k, so a signature
    whose R is sB verifies for any message at all.
    """
    return _encode(_scalar_mult(8, point)) == _encode(_IDENTITY)


def verify(message: bytes, signature: bytes, public: bytes) -> bool:
    if len(signature) != 64 or len(public) != 32:
        return False
    big_a = _decode(public)
    big_r = _decode(signature[:32])
    if big_a is None or big_r is None:
        return False
    if _is_small_order(big_a) or _is_small_order(big_r):
        # RFC 8032, section 5.1.7: a small-order A or R is not a valid signature.
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= Q:
        return False
    k = _hash_int(signature[:32] + public + message) % Q
    left = _scalar_mult(s, BASE)
    right = _add(big_r, _scalar_mult(k, big_a))
    return _encode(left) == _encode(right)
