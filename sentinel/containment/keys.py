"""Key hierarchy and the four key states.

Development keys only. The private half of any key that matters is never
committed, never enters CI, and never appears in a bundle; a bundle carries
public keys and signatures, nothing else.

The hierarchy in this phase:

    offline root            (not in the repository, not in CI, not used at run time)
      └─ policy keys        (sign the policy; one per policy version)
      └─ supervisor key     (signs registrations, the run manifest, finalization)
      └─ source keys        (one Ed25519 key per source instance; sign that
                             source's events, counters and checkpoints)

Rotation is cross-signed: the retiring key signs the statement that names its
successor, and the successor signs the same statement. That is what lets a
verifier follow the chain without trusting the bundle's own claim about which
key came next.

The four states a key can be in, and what each does to evidence:

* ``valid``                — signatures verify and are trusted.
* ``rotated``              — trusted for events at a sequence *before* the
                             rotation; anything later must carry the successor.
* ``revoked_before_issue`` — trusted only for events before its effective
                             sequence; everything at or after it is rejected.
* ``revoked_compromise``   — nothing it signed is trusted. The bundle becomes
                             ``unverified``: a signature that verifies under a
                             compromised key proves nothing.
"""

from __future__ import annotations

import hashlib
import os

from . import crypto

KEY_STATES = ("valid", "rotated", "revoked_before_issue", "revoked_compromise")


class UnknownKey(LookupError):
    """The key is not in the ring, so nothing it signed can be attributed."""


def generate_keypair() -> tuple[bytes, bytes]:
    """A development Ed25519 key pair: (secret, public)."""
    secret = os.urandom(32)
    return secret, crypto.public_key(secret)


def key_id_for(public: bytes) -> str:
    """A stable, public identifier for a key."""
    return "ed25519:" + hashlib.sha256(bytes(public)).hexdigest()[:16]


class KeyRing:
    """The keys a verifier is willing to attribute events to, with their state."""

    def __init__(self) -> None:
        self._entries: dict[str, dict] = {}
        self._by_source: dict[str, str] = {}

    def add(self, key_id: str, public: bytes, *, state: str = "valid",
            source: str | None = None) -> str:
        if state not in KEY_STATES:
            raise ValueError(f"unknown key state {state!r}")
        self._entries[key_id] = {
            "public": bytes(public),
            "state": state,
            "effective_sequence": None,
            "rotation_sequence": None,
            "successor": None,
            "source": source,
        }
        if source:
            self._by_source[source] = key_id
        return key_id

    def has(self, key_id: str) -> bool:
        return key_id in self._entries

    def public(self, key_id: str) -> bytes:
        try:
            return self._entries[key_id]["public"]
        except KeyError as exc:
            raise UnknownKey(key_id) from exc

    def state(self, key_id: str) -> str:
        try:
            return self._entries[key_id]["state"]
        except KeyError as exc:
            raise UnknownKey(key_id) from exc

    def source_for(self, key_id: str) -> str | None:
        return self._entries.get(key_id, {}).get("source")

    def key_id_for_source(self, source: str) -> str:
        try:
            return self._by_source[source]
        except KeyError as exc:
            raise UnknownKey(f"no key registered for source {source!r}") from exc

    def successor_of(self, key_id: str) -> str | None:
        return self._entries.get(key_id, {}).get("successor")

    def accepted_keys_for(self, source: str) -> set[str]:
        """Every key this source has held, in this ring's record of the chain.

        Which of them may sign a *particular* event is decided by
        :meth:`resolve`, not here: a retired key stays attributable for the
        events it signed before it retired, and for nothing after.
        """
        return {key_id for key_id, entry in self._entries.items() if entry.get("source") == source}

    def rotate(self, old_key_id: str, new_public: bytes, *, rotation_sequence: int,
               new_key_id: str | None = None, source: str | None = None) -> str:
        """Record a cross-signed rotation: the old key retires into the new one."""
        if old_key_id not in self._entries:
            raise UnknownKey(old_key_id)
        entry = self._entries[old_key_id]
        source = source or entry["source"]
        new_id = new_key_id or key_id_for(new_public)
        entry["state"] = "rotated"
        entry["rotation_sequence"] = int(rotation_sequence)
        entry["successor"] = new_id
        self.add(new_id, new_public, source=source)
        return new_id

    def revoke(self, key_id: str, *, reason: str, effective_sequence: int) -> None:
        if reason not in ("before_issue", "compromise"):
            raise ValueError("reason must be 'before_issue' or 'compromise'")
        if key_id not in self._entries:
            raise UnknownKey(key_id)
        state = "revoked_before_issue" if reason == "before_issue" else "revoked_compromise"
        self._entries[key_id]["state"] = state
        self._entries[key_id]["effective_sequence"] = int(effective_sequence)

    def resolve(self, key_id: str, sequence: int) -> tuple[bool, str, str]:
        """Can this key be trusted for an event at this global sequence?"""
        if key_id not in self._entries:
            return False, "unregistered", f"key {key_id!r} is not in the ring"
        entry = self._entries[key_id]
        state = entry["state"]
        if state == "valid":
            return True, state, ""
        if state == "rotated":
            rotation = entry["rotation_sequence"]
            if rotation is not None and sequence >= rotation:
                return False, state, (f"key {key_id!r} was rotated at sequence {rotation}; "
                                      f"events at or after it must be signed by {entry['successor']}")
            return True, state, ""
        if state == "revoked_before_issue":
            effective = entry["effective_sequence"]
            if effective is not None and sequence >= effective:
                return False, state, (f"key {key_id!r} was revoked before issue "
                                      f"(effective sequence {effective})")
            return True, state, ""
        if state == "revoked_compromise":
            return False, state, (f"key {key_id!r} was revoked for compromise: "
                                  f"nothing it signed can be trusted")
        return False, state, f"unknown key state {state!r}"
