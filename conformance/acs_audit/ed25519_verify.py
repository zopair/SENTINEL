"""Ed25519 verification, RFC 8032, standard library only.

The suite needs to say whether a bundle's signatures verify, and it must not
borrow the implementation it is checking. This is an independent, deliberately
compact verifier: point decompression, the twisted-Edwards addition law in
extended coordinates, one scalar multiplication per check.

It is a verifier only. There is no signing code here, because a conformance
suite that can sign can also produce the evidence it is asked to judge.
"""

from __future__ import annotations

import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1, 1, 0)


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


def _recover_x(y: int, sign: int) -> int:
    if y >= P:
        raise ValueError("y is not reduced")
    xx = (y * y - 1) * _inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - xx) % P != 0:
        raise ValueError("point is not on the curve")
    if x == 0 and sign:
        raise ValueError("negative zero is not a valid encoding")
    if x % 2 != sign:
        x = P - x
    return x


def _add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    dd = 2 * z1 * z2 % P
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _double(p):
    return _add(p, p)


def _mul(scalar: int, point):
    result = IDENTITY
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _add(result, addend)
        addend = _double(addend)
        scalar >>= 1
    return result


def _compress(point) -> bytes:
    x, y, z, _ = point
    zinv = _inv(z)
    x = x * zinv % P
    y = y * zinv % P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decompress(data: bytes):
    if len(data) != 32:
        raise ValueError("a point is 32 bytes")
    value = int.from_bytes(data, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return (x, y, 1, x * y % P)


BASE_Y = 4 * _inv(5) % P
BASE = (_recover_x(BASE_Y, 0), BASE_Y, 1, _recover_x(BASE_Y, 0) * BASE_Y % P)


def _expand(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    return scalar, digest[32:]


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True when ``signature`` is a valid Ed25519 signature by ``public_key``."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_point = _decompress(public_key)
    except ValueError:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    try:
        r_point = _decompress(r_bytes)
    except ValueError:
        return False
    challenge = int.from_bytes(
        hashlib.sha512(r_bytes + public_key + message).digest(), "little") % L
    left = _mul(s, BASE)
    right = _add(r_point, _mul(challenge, a_point))
    return _compress(left) == _compress(right)


def public_from_seed(seed: bytes) -> bytes:
    """Only used by the suite's own self-test to make a key it controls."""
    scalar, prefix = _expand(seed)
    return _compress(_mul(scalar, BASE))


def sign(seed: bytes, message: bytes) -> bytes:
    """Only used by the suite's self-test. Never used on bundle data."""
    scalar, prefix = _expand(seed)
    public = _compress(_mul(scalar, BASE))
    nonce = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_bytes = _compress(_mul(nonce, BASE))
    challenge = int.from_bytes(
        hashlib.sha512(r_bytes + public + message).digest(), "little") % L
    s = (nonce + challenge * scalar) % L
    return r_bytes + s.to_bytes(32, "little")
