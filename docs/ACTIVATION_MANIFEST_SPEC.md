# Event Activation Manifest specification

The schema says what shape an event may have. The activation manifest says which of
those shapes this release actually uses. Enabling a reserved type in a later phase
changes the manifest and its own version, and leaves the schema alone.

## Format

```json
{
  "activation_version": "1",
  "schema_version": "2.0",
  "activated": {
    "<event type>": {
      "version": "1",
      "acceptance_tests": ["tests/..."],
      "rejection_tests": ["tests/..."]
    }
  },
  "reserved": ["read_effect", "secret_use", "delegation_grant"],
  "key_id": "ed25519:...",
  "signature": "<hex>"
}
```

The manifest has its own version, independent of the schema version, and every
activation carries its own version. An activation without a version, or without declared
acceptance and rejection tests, is refused: an activation that cannot point at the tests
that justify it is a claim, not a control.

## Signature

Ed25519 over the canonical manifest with `key_id` and `signature` removed. In this phase
the activation key is a development key; the production key hierarchy arrives with the
anchoring phase and never enters the repository.

## The four checks

The verifier runs these in order and records each result:

1. the event conforms to the frozen schema version;
2. a valid activation exists for the event's type;
3. a reserved or unactivated type is rejected;
4. the activation carries its own version and its declared tests.

A fifth check runs at the bundle level: the activation version the bundle carries must
be the one the events claim, and a bundle that names an older activation than the pinned
one is refused rather than silently accepted.
