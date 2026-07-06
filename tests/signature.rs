//! Ed25519 round-trip: sign the canonical bytes with a locally generated key,
//! then confirm `verify_audit_event` validates the resulting event.

use ed25519_dalek::{Signer, SigningKey};
use invoance::audit_canonical::{canonical_audit_bytes, payload_hash_hex};
use invoance::{verify_audit_event, KeySource};
use serde_json::json;

fn make_signed_event(seed: [u8; 32]) -> serde_json::Value {
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();

    // The fields that go into the signed input (matching audit_verify's builder).
    let signed_input = json!({
        "org_id": "org_xyz",
        "event_id": "evt_42",
        "seq": 3,
        "ingested_at": "2026-07-06T09:00:00Z",
        "action": "record.update",
        "occurred_at": "2026-07-06T08:59:59.900Z",
        "actor": { "type": "service", "id": "svc_ci" },
        "targets": [],
        "metadata": { "region": "eu" }
    });

    let canonical = canonical_audit_bytes(&signed_input).unwrap();
    let sig = sk.sign(&canonical);
    let payload_hash = payload_hash_hex(&canonical);

    // The event as the API would return it: `id` (not event_id), embedded key,
    // hex signature, payload_hash.
    json!({
        "id": "evt_42",
        "org_id": "org_xyz",
        "seq": 3,
        "ingested_at": "2026-07-06T09:00:00Z",
        "action": "record.update",
        "occurred_at": "2026-07-06T08:59:59.900Z",
        "actor": { "type": "service", "id": "svc_ci" },
        "targets": [],
        "metadata": { "region": "eu" },
        "payload_hash": payload_hash,
        "signature": hex::encode(sig.to_bytes()),
        "signing_public_key": hex::encode(vk.to_bytes()),
    })
}

#[test]
fn round_trip_verifies_with_embedded_key() {
    let event = make_signed_event([7u8; 32]);
    let res = verify_audit_event(&event, None);
    assert!(res.valid, "expected valid, got reason {:?}", res.reason);
    assert_eq!(res.reason, None);
    assert_eq!(res.key_source, KeySource::Event);
    assert!(!res.payload_hash.is_empty());
}

#[test]
fn round_trip_verifies_with_pinned_key() {
    let event = make_signed_event([9u8; 32]);
    let pinned = event
        .get("signing_public_key")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();
    let res = verify_audit_event(&event, Some(&pinned));
    assert!(res.valid);
    assert_eq!(res.key_source, KeySource::Pinned);
}

#[test]
fn tampered_payload_fails() {
    let mut event = make_signed_event([11u8; 32]);
    // Tamper with the action after signing.
    event["action"] = json!("record.delete");
    let res = verify_audit_event(&event, None);
    assert!(!res.valid);
    // payload_hash was present and no longer matches the recomputed one.
    assert_eq!(res.reason.as_deref(), Some("payload_hash_mismatch"));
}

#[test]
fn wrong_key_fails_signature() {
    let mut event = make_signed_event([13u8; 32]);
    // Swap in a different key without re-signing and drop payload_hash so the
    // mismatch check passes and we reach the signature check.
    let other = SigningKey::from_bytes(&[99u8; 32]);
    event["signing_public_key"] = json!(hex::encode(other.verifying_key().to_bytes()));
    event.as_object_mut().unwrap().remove("payload_hash");
    let res = verify_audit_event(&event, None);
    assert!(!res.valid);
    assert_eq!(res.reason.as_deref(), Some("signature_invalid"));
}

#[test]
fn missing_signature_reported() {
    let mut event = make_signed_event([15u8; 32]);
    event.as_object_mut().unwrap().remove("signature");
    let res = verify_audit_event(&event, None);
    assert!(!res.valid);
    assert_eq!(res.reason.as_deref(), Some("no_signature"));
}
