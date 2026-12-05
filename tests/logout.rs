mod common;

use common::{CLIENT_ID, id_token_claims, provider};
use laravel::testing::prelude::*;
use serde_json::json;
use url::Url;

#[laravel::test(app = common::create)]
async fn logging_out_goes_to_the_end_session_endpoint(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));

    let response = app.post("/logout").await;

    let location = Url::parse(response.header("location").unwrap()).unwrap();
    let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(
        location.as_str().split('?').next(),
        Some("https://id.example.test/oauth/logout")
    );
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["post_logout_redirect_uri"], "https://app.example.test/goodbye");
}

#[laravel::test(app = common::create)]
async fn an_inertia_logout_leaves_with_a_full_page_load(app: Application) {
    let _provider = provider(id_token_claims(), json!({}));

    let response = app.post("/logout").header("x-inertia", "true").await;

    response.assert_status(409);
    assert!(
        response
            .header("x-inertia-location")
            .unwrap()
            .starts_with("https://id.example.test/oauth/logout?")
    );
}
