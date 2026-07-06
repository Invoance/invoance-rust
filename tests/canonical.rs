//! Golden tests for audit canonicalization, timestamp normalization, and the
//! content-idempotency-key derivation.

use invoance::audit_canonical::{canonical_audit_bytes, normalize_ts, payload_hash_hex};
use invoance::content_idempotency_key;
use serde_json::json;

#[test]
fn normalize_ts_truncates_to_millis_and_utc() {
    // Fractional seconds truncated (not rounded) to 3 digits.
    assert_eq!(
        normalize_ts("2026-07-06T12:34:56.789999Z").unwrap(),
        "2026-07-06T12:34:56.789Z"
    );
    // No fractional part -> .000
    assert_eq!(
        normalize_ts("2026-07-06T12:34:56Z").unwrap(),
        "2026-07-06T12:34:56.000Z"
    );
    // Lowercase 't'/'z' accepted.
    assert_eq!(
        normalize_ts("2026-07-06t00:00:00.5z").unwrap(),
        "2026-07-06T00:00:00.500Z"
    );
    // Positive offset converted to UTC.
    assert_eq!(
        normalize_ts("2026-07-06T14:34:56.120+02:00").unwrap(),
        "2026-07-06T12:34:56.120Z"
    );
    // Negative offset converted to UTC (crosses midnight backwards).
    assert_eq!(
        normalize_ts("2026-07-06T01:00:00-05:00").unwrap(),
        "2026-07-06T06:00:00.000Z"
    );
}

#[test]
fn normalize_ts_rejects_garbage() {
    assert!(normalize_ts("not-a-timestamp").is_err());
    assert!(normalize_ts("2026-07-06 12:34:56Z").is_err()); // space instead of T
    assert!(normalize_ts("2026-07-06T12:34:56").is_err()); // no offset
}

#[test]
fn canonical_audit_golden() {
    // A known event. Keys deliberately out of order and with a null member and
    // a nested object to exercise deep sorting + null stripping.
    let event = json!({
        "occurred_at": "2026-07-06T12:00:00.250000Z",
        "org_id": "org_abc",
        "event_id": "evt_1",
        "seq": 7,
        "ingested_at": "2026-07-06T12:00:01Z",
        "action": "user.login",
        "actor": { "type": "user", "id": "u_1", "name": null },
        "targets": [{ "id": "t_1", "type": "doc" }],
        "metadata": { "z": 1, "a": 2 },
        "context": null
    });

    let canonical = canonical_audit_bytes(&event).unwrap();
    let s = String::from_utf8(canonical.clone()).unwrap();

    // Every object's keys are sorted alphabetically; nulls (context, actor.name)
    // are stripped; schema_id is forced; timestamps normalized.
    let expected = concat!(
        "{",
        "\"action\":\"user.login\",",
        "\"actor\":{\"id\":\"u_1\",\"type\":\"user\"},",
        "\"event_id\":\"evt_1\",",
        "\"ingested_at\":\"2026-07-06T12:00:01.000Z\",",
        "\"metadata\":{\"a\":2,\"z\":1},",
        "\"occurred_at\":\"2026-07-06T12:00:00.250Z\",",
        "\"org_id\":\"org_abc\",",
        "\"schema_id\":\"invoance.audit/1\",",
        "\"seq\":7,",
        "\"targets\":[{\"id\":\"t_1\",\"type\":\"doc\"}]",
        "}"
    );
    assert_eq!(s, expected);

    // Hash of those exact bytes.
    let expected_hash = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(expected.as_bytes());
        hex::encode(h.finalize())
    };
    assert_eq!(payload_hash_hex(&canonical), expected_hash);
}

#[test]
fn content_idempotency_key_is_stable_and_order_independent() {
    let a = json!({ "b": 2, "a": 1, "nested": { "y": 1, "x": 2 } });
    let b = json!({ "nested": { "x": 2, "y": 1 }, "a": 1, "b": 2 });
    let ka = content_idempotency_key(&a);
    let kb = content_idempotency_key(&b);
    assert_eq!(ka, kb, "key must be independent of source key order");
    assert!(ka.starts_with("idem_"));
    assert_eq!(ka.len(), "idem_".len() + 64);

    // Golden value against a hand-computed stable stringify.
    let stable = r#"{"a":1,"b":2,"nested":{"x":2,"y":1}}"#;
    let expected = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(stable.as_bytes());
        format!("idem_{}", hex::encode(h.finalize()))
    };
    assert_eq!(ka, expected);
}
