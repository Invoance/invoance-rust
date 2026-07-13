//! Audit org lifecycle tests against a mock server: rename (and clear),
//! archive/unarchive, delete, and the include_archived listing option.

use invoance::models::{ListAuditOrgsParams, UpdateAuditOrgParams};
use invoance::{ClientConfig, InvoanceClient};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(base_url: &str) -> InvoanceClient {
    InvoanceClient::from_config(ClientConfig {
        api_key: Some("inv_test_key".into()),
        base_url: Some(base_url.into()),
        ..Default::default()
    })
    .unwrap()
}

fn org_json(name: Option<&str>, archived_at: Option<&str>) -> serde_json::Value {
    json!({
        "id": "aorg_1",
        "organization_id": "org_customer_1",
        "external_id": "org_customer_1",
        "name": name,
        "retention_days": 365,
        "created_at": "2026-07-01T00:00:00Z",
        "archived_at": archived_at
    })
}

#[tokio::test]
async fn orgs_update_sends_patch_with_name() {
    let server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/audit/orgs/aorg_1"))
        .and(header("authorization", "Bearer inv_test_key"))
        .and(header("content-type", "application/json"))
        .and(body_json(json!({ "name": "New Name" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(org_json(Some("New Name"), None)))
        .mount(&server)
        .await;

    let c = client(&server.uri());
    let org = c
        .audit()
        .orgs
        .update(
            "aorg_1",
            UpdateAuditOrgParams {
                name: Some("New Name".into()),
            },
        )
        .await
        .expect("update should succeed");
    assert_eq!(org["name"], "New Name");
    assert_eq!(org["archived_at"], serde_json::Value::Null);
}

#[tokio::test]
async fn orgs_update_none_sends_json_null_to_clear_name() {
    let server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/audit/orgs/aorg_1"))
        .and(body_json(json!({ "name": null })))
        .respond_with(ResponseTemplate::new(200).set_body_json(org_json(None, None)))
        .mount(&server)
        .await;

    let c = client(&server.uri());
    let org = c
        .audit()
        .orgs
        .update("aorg_1", UpdateAuditOrgParams { name: None })
        .await
        .expect("clear should succeed");
    assert_eq!(org["name"], serde_json::Value::Null);
}

#[tokio::test]
async fn orgs_archive_posts_to_archive_path() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/audit/orgs/aorg_1/archive"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(org_json(Some("Acme"), Some("2026-07-13T00:00:00Z"))),
        )
        .mount(&server)
        .await;

    let c = client(&server.uri());
    let org = c
        .audit()
        .orgs
        .archive("aorg_1")
        .await
        .expect("archive should succeed");
    assert_eq!(org["archived_at"], "2026-07-13T00:00:00Z");
}

#[tokio::test]
async fn orgs_unarchive_posts_to_unarchive_path() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/audit/orgs/aorg_1/unarchive"))
        .respond_with(ResponseTemplate::new(200).set_body_json(org_json(Some("Acme"), None)))
        .mount(&server)
        .await;

    let c = client(&server.uri());
    let org = c
        .audit()
        .orgs
        .unarchive("aorg_1")
        .await
        .expect("unarchive should succeed");
    assert_eq!(org["archived_at"], serde_json::Value::Null);
}

#[tokio::test]
async fn orgs_delete_success() {
    let server = MockServer::start().await;

    Mock::given(method("DELETE"))
        .and(path("/v1/audit/orgs/aorg_1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "deleted": true, "id": "aorg_1" })),
        )
        .mount(&server)
        .await;

    let c = client(&server.uri());
    let resp = c
        .audit()
        .orgs
        .delete("aorg_1")
        .await
        .expect("delete should succeed");
    assert_eq!(resp["deleted"], true);
    assert_eq!(resp["id"], "aorg_1");
}

#[tokio::test]
async fn orgs_delete_conflict_maps_to_conflict_error() {
    let server = MockServer::start().await;

    Mock::given(method("DELETE"))
        .and(path("/v1/audit/orgs/aorg_1"))
        .respond_with(
            ResponseTemplate::new(409).set_body_json(json!({ "error": "org_not_deletable" })),
        )
        .mount(&server)
        .await;

    let c = client(&server.uri());
    let err = c
        .audit()
        .orgs
        .delete("aorg_1")
        .await
        .expect_err("should error");
    assert!(err.is_conflict());
    assert_eq!(err.status_code(), Some(409));
    assert_eq!(err.error_code(), Some("org_not_deletable"));
}

#[tokio::test]
async fn orgs_list_sends_include_archived_when_set() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/audit/orgs"))
        .and(query_param("include_archived", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [org_json(Some("Acme"), Some("2026-07-13T00:00:00Z"))]
        })))
        .mount(&server)
        .await;

    let c = client(&server.uri());
    let listed = c
        .audit()
        .orgs
        .list(ListAuditOrgsParams {
            include_archived: Some(true),
        })
        .await
        .expect("list should succeed");
    assert_eq!(listed["orgs"][0]["archived_at"], "2026-07-13T00:00:00Z");
}

#[tokio::test]
async fn orgs_list_omits_include_archived_by_default() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/audit/orgs"))
        .and(query_param_is_missing("include_archived"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "orgs": [] })))
        .mount(&server)
        .await;

    let c = client(&server.uri());
    c.audit()
        .orgs
        .list(Default::default())
        .await
        .expect("list should succeed");
}
