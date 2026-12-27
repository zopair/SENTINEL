"""Ed25519 signatures, standard library only.

RFC 8032 Ed25519 over a pure-Python implementation of the twisted Edwards curve.
The test suite checks it against the RFC's own test vector before anything else
uses it, because a signature scheme that is merely plausible is worse than none.
"""

from __future__ import annotations

import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(value: int) -> int:
    return pow(value, P - 2, P)


def _recover_x(y: int) -> int:
    xx = (y * y - 1) * _inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - xx) % P != 0:
        raise ValueError("point is not on the curve")
    if x % 2 != 0:
        x = P - x
    return x


def _add(left: tuple[int, int, int, int], right: tuple[int, int, int, int]):
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _mul(scalar: int, point: tuple[int, int, int, int]):
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = _inv(z)
    x, y = x * z_inv % P, y * z_inv % P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decode(encoded: bytes) -> tuple[int, int, int, int]:
    value = int.from_bytes(encoded, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y)
    if (x & 1) != sign:
        x = P - x
    return (x, y, 1, x * y % P)


_BASE_Y = 4 * _inv(5) % P
BASE = (_recover_x(_BASE_Y), _BASE_Y, 1, _recover_x(_BASE_Y) * _BASE_Y % P)


def _expand(secret: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(secret).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def public_key(secret: bytes) -> bytes:
    """The 32-byte public key for a 32-byte secret."""
    if len(secret) != 32:
        raise ValueError("an Ed25519 secret must be 32 bytes")
    scalar, _ = _expand(secret)
    return _encode(_mul(scalar, BASE))


def sign(message: bytes, secret: bytes) -> bytes:
    """A 64-byte detached signature over ``message``."""
    scalar, prefix = _expand(secret)
    public = _encode(_mul(scalar, BASE))
    nonce = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r = _encode(_mul(nonce, BASE))
    challenge = int.from_bytes(hashlib.sha512(r + public + message).digest(), "little") % L
    s = (nonce + challenge * scalar) % L
    return r + int.to_bytes(s, 32, "little")


def verify(message: bytes, signature: bytes, public: bytes) -> bool:
    """True only for a valid signature by the holder of ``public``."""
    if len(signature) != 64 or len(public) != 32:
        return False
    r, s = signature[:32], int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    try:
        a = _decode(public)
        r_point = _decode(r)
    except ValueError:
        return False
    challenge = int.from_bytes(hashlib.sha512(r + public + message).digest(), "little") % L
    return _encode(_mul(s, BASE)) == _encode(_add(r_point, _mul(challenge, a)))
