"""The Event Activation Manifest: which event types are active, at which version.

The schema version answers "what shape may an event have". The activation
manifest answers "which of those shapes may appear in this release". Enabling a
reserved type changes the manifest and its own version; it never changes the
frozen schema.

The manifest is signed. The four checks the verifier runs are, in order:

1. the event conforms to the frozen schema version;
2. a valid activation exists for the event's type;
3. a reserved or unactivated type is rejected;
4. an activation without its own version, or without declared acceptance and
   rejection tests, is rejected.
"""

from __future__ import annotations

import json
from typing import Any

from . import crypto
from .broker import canonical
from .schema import (SCHEMA_VERSIONS, 
    ACTIVATION_SCHEMA_VERSION,
    EVENT_SCHEMA_VERSION,
    RESERVED_EVENT_TYPES,
    SchemaError,
    validate_event,
)

SIGNATURE_FIELDS = ("key_id", "signature")


def _signed_body(manifest: dict[str, Any]) -> bytes:
    body = {key: value for key, value in manifest.items() if key not in SIGNATURE_FIELDS}
    canonical_bytes = canonical(body)
    return canonical_bytes if isinstance(canonical_bytes, bytes) else canonical_bytes.encode("utf-8")


def _validate_activation_entries(manifest: dict[str, Any]) -> None:
    activated = manifest.get("activated")
    if not isinstance(activated, dict):
        raise SchemaError("activated: an activation manifest needs an 'activated' object")
    for event_type, entry in activated.items():
        if not isinstance(entry, dict):
            raise SchemaError(f"activated.{event_type}: must be an object")
        version = entry.get("version")
        if not isinstance(version, str) or not version.strip():
            raise SchemaError(f"activated.{event_type}: missing its own activation version")
        for field in ("acceptance_tests", "rejection_tests"):
            tests = entry.get(field)
            if not isinstance(tests, list) or not tests:
                raise SchemaError(f"activated.{event_type}: no {field.replace('_', ' ')} declared; "
                                  f"an activation without its tests is refused")
    reserved = manifest.get("reserved")
    if not isinstance(reserved, list):
        raise SchemaError("reserved: a manifest must list the reserved types, even if empty")
    overlap = set(activated) & set(reserved)
    if overlap:
        raise SchemaError(f"a type cannot be both activated and reserved: {sorted(overlap)}")


def build_manifest(*, schema_version: str, activated: dict[str, dict[str, Any]],
                   reserved: list[str] | None = None) -> dict[str, Any]:
    """Assemble an unsigned manifest."""
    return {
        "activation_version": ACTIVATION_SCHEMA_VERSION,
        "schema_version": schema_version,
        "activated": activated,
        "reserved": sorted(reserved if reserved is not None else RESERVED_EVENT_TYPES),
    }


def sign_manifest(manifest: dict[str, Any], secret: bytes, *, key_id: str) -> dict[str, Any]:
    """Validate and sign a manifest with the development signing key."""
    if not isinstance(manifest.get("activation_version"), str) or not manifest["activation_version"]:
        raise SchemaError("activation_version: the manifest needs its own version")
    if manifest.get("schema_version") not in SCHEMA_VERSIONS:
        raise SchemaError(f"schema_version: expected one of {SCHEMA_VERSIONS!r}")
    _validate_activation_entries(manifest)
    signed = dict(manifest)
    signed["key_id"] = key_id
    signed["signature"] = crypto.sign(_signed_body(signed), secret).hex()
    return signed


def load_manifest(text: str | dict[str, Any], *, public_key: bytes) -> dict[str, Any]:
    """Parse, verify and validate a manifest."""
    manifest = json.loads(text) if isinstance(text, str) else dict(text)
    if not isinstance(manifest.get("activation_version"), str) or not manifest["activation_version"]:
        raise SchemaError("activation_version: the manifest needs its own version")
    if manifest.get("schema_version") not in SCHEMA_VERSIONS:
        raise SchemaError(f"schema_version: expected one of {SCHEMA_VERSIONS!r}")
    signature = manifest.get("signature")
    if not isinstance(signature, str):
        raise SchemaError("signature: the manifest is not signed")
    try:
        raw = bytes.fromhex(signature)
    except ValueError as exc:
        raise SchemaError(f"signature: not hexadecimal ({exc})") from exc
    if not crypto.verify(_signed_body(manifest), raw, public_key):
        raise SchemaError("signature: does not verify against the activation public key")
    _validate_activation_entries(manifest)
    return manifest


def verify_activation(event: dict[str, Any], manifest: dict[str, Any], *,
                      public_key: bytes) -> dict[str, Any]:
    """Run the four activation checks for one event."""
    verdict = {"activated": False, "schema_ok": False, "activation_version": "",
               "event_type": event.get("event_type", ""), "reason": ""}
    if not isinstance(manifest.get("signature"), str):
        manifest = load_manifest(manifest, public_key=public_key)
    event_type = event.get("event_type")
    entry = (manifest.get("activated") or {}).get(event_type)
    if event_type in (manifest.get("reserved") or []):
        verdict["reason"] = f"event type {event_type!r} is reserved and not activated"
        return verdict
    if entry is None:
        verdict["reason"] = f"event type {event_type!r} is not activated by this manifest"
        return verdict
    try:
        validate_event(event)
    except SchemaError as exc:
        verdict["reason"] = f"schema: {exc}"
        return verdict
    verdict["schema_ok"] = True
    verdict["activation_version"] = str(entry.get("version", ""))
    verdict["activated"] = True
    return verdict
