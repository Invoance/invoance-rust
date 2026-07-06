//! AI Attestations: ingest, verify by payload, verify signature offline.
//!
//! ```bash
//! INVOANCE_API_KEY=inv_live_... cargo run --example attestations
//! ```

use invoance::models::IngestAttestationParams;
use invoance::InvoanceClient;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = InvoanceClient::new()?;

    let att = client
        .attestations()
        .ingest(IngestAttestationParams {
            r#type: "output".into(),
            input: "Summarize this contract".into(),
            output: "The contract states...".into(),
            model_provider: "openai".into(),
            model_name: "gpt-4o".into(),
            model_version: "2025-01-01".into(),
            subject: json!({ "user_id": "u_42" }).as_object().cloned(),
            ..Default::default()
        })
        .await?;
    println!("attestation_id = {}", att.attestation_id);

    // Fetch the canonical raw record and verify it by content hash. Passing the
    // raw string preserves key order (required — the server hashes with struct
    // field order, not alphabetical).
    let raw = client.attestations().get_raw(&att.attestation_id).await?;
    let raw_string = serde_json::to_string(&raw)?;
    let verify = client
        .attestations()
        .verify_payload(&att.attestation_id, raw_string.as_str())
        .await?;
    println!("payload match_result = {}", verify.match_result);

    // Verify the Ed25519 signature fully client-side (no server trust needed).
    let sig = client
        .attestations()
        .verify_signature(&att.attestation_id)
        .await?;
    println!("signature valid = {} ({:?})", sig.valid, sig.reason);

    Ok(())
}
