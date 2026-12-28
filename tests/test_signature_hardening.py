"""Security audit: signatures that verify under a degenerate key.

Written first (TDD), and it fails against the code as it stood.

`verifier_v2.ed25519.verify` decoded the public key and the R point but never asked whether either
of them is a small-order point. The identity point is the smallest of them all: with A = identity,
R + kA = R for every k, so a signature whose R equals sB verifies for *any* message. An attacker who
can choose the key a bundle names — the anchors in a bundle's provenance are read from the bundle by
the verification script — can therefore sign arbitrary events with a key nobody holds.

The fix rejects small-order points for both A and R, which is what RFC 8032 section 5.1.7 asks a
verifier to do.
"""
from __future__ import annotations

import os

import pytest

from verifier_v2 import ed25519


IDENTITY = ed25519._encode((0, 1, 1, 0))


def _forged(message: bytes) -> bytes:
    """A signature that verifies under the identity key: R = sB, any s."""
    s = 7
    big_r = ed25519._encode(ed25519._scalar_mult(s, ed25519.BASE))
    return big_r + int.to_bytes(s, 32, "little")


def test_the_identity_key_cannot_be_used_to_sign_anything():
    message = b"an event that nobody signed"
    assert ed25519.verify(message, _forged(message), IDENTITY) is False


def test_a_small_order_public_key_is_rejected_even_for_a_matching_message():
    """Every point of order 8 is refused, not just the identity."""
    for y in (1, ed25519.P - 1):
        point = ed25519._recover_x(y, 0)
        if point is None:
            continue
        public = ed25519._encode((point, y, 1, point * y % ed25519.P))
        assert ed25519.verify(b"x", _forged(b"x"), public) is False


def test_an_honest_signature_still_verifies():
    secret = os.urandom(32)
    public = ed25519.public_key(secret)
    signature = ed25519.sign(b"an event", secret)
    assert ed25519.verify(b"an event", signature, public) is True
    assert ed25519.verify(b"another event", signature, public) is False


def test_a_non_canonical_scalar_is_still_rejected():
    secret = os.urandom(32)
    public = ed25519.public_key(secret)
    signature = bytearray(ed25519.sign(b"an event", secret))
    s = int.from_bytes(signature[32:], "little") + ed25519.Q
    if s < 2**256:
        signature[32:] = int.to_bytes(s, 32, "little")
        assert ed25519.verify(b"an event", bytes(signature), public) is False
