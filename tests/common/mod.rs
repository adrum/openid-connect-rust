#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::auth::social::{self, Provider};
use laravel::foundation::ApplicationBuilder;
use laravel::http::client::{self, HttpFake};
use laravel::testing::prelude::*;
use laravel_openid_connect::OpenIdConnect;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};

pub const ISSUER: &str = "https://id.example.test";
pub const CLIENT_ID: &str = "client-123";

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_URL", "https://app.example.test"),
            ("OIDC_PROVIDERS", "acme"),
            ("ACME_ISSUER", ISSUER),
            ("ACME_SCOPES", "roles"),
            ("ACME_CLIENT_ID", CLIENT_ID),
            ("ACME_CLIENT_SECRET", "secret"),
        ])
        .with_providers(|providers| {
            providers.add(OpenIdConnect);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/auth/{provider}/redirect", redirect);
                route.get("/auth/{provider}/callback", callback);
                route.post("/logout", logout);
            });
        })
}

pub fn create() -> Application {
    configure().create()
}

async fn redirect(Params(provider): Params<Provider>) -> laravel::Result<Redirect> {
    social::redirect(provider)
}

async fn callback(Params(provider): Params<Provider>) -> laravel::Result<Json<Value>> {
    let user = social::user(provider).await?;

    Ok(Json(json!({
        "provider": user.provider,
        "id": user.id,
        "name": user.name,
        "nickname": user.nickname,
        "email": user.verified_email(),
        "avatar": user.avatar,
        "raw": user.raw,
    })))
}

async fn logout(request: Request) -> laravel::Result<Redirect> {
    laravel_openid_connect::logout("acme")
        .return_to("/goodbye")
        .redirect(&request)
        .await
}

pub fn discovery() -> Value {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/oauth/authorize"),
        "token_endpoint": format!("{ISSUER}/oauth/token"),
        "userinfo_endpoint": format!("{ISSUER}/oauth/user"),
        "jwks_uri": format!("{ISSUER}/oauth/jwks"),
        "end_session_endpoint": format!("{ISSUER}/oauth/logout"),
        "backchannel_logout_supported": true,
    })
}

pub fn id_token_claims() -> Value {
    let now = laravel::now().timestamp().as_second();
    json!({
        "iss": ISSUER,
        "sub": "42",
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "sid": "op-session-1",
        "email": "taylor@example.com",
        "email_verified": true,
    })
}

/// A fake identity provider: discovery, the token endpoint issuing an ID token with `claims`,
/// and the user info endpoint answering with `user_info`.
pub fn provider(claims: Value, user_info: Value) -> HttpFake {
    client::fake()
        .with("id.example.test/.well-known/openid-configuration", discovery())
        .with(
            "id.example.test/oauth/token",
            json!({
                "access_token": "access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": unsigned_jwt(&claims),
            }),
        )
        .with("id.example.test/oauth/user", user_info)
        .with("id.example.test/oauth/jwks", json!({ "keys": [signing_jwk()] }))
        .prevent_stray_requests()
}

/// An ID token as the token endpoint returns it. Social login trusts it because it came over TLS,
/// so its signature is never read.
pub fn unsigned_jwt(claims: &Value) -> String {
    format!(
        "{}.{}.signature",
        encode(&json!({ "alg": "RS256", "typ": "JWT" })),
        encode(claims)
    )
}

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

pub fn signing_jwk() -> Value {
    let point = signing_key().verifying_key().to_sec1_point(false);
    let bytes = point.as_bytes();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "key-1",
        "alg": "ES256",
        "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(&bytes[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&bytes[33..65]),
    })
}

/// A JWT signed with the provider's ES256 key.
pub fn signed_jwt(claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        encode(&json!({ "alg": "ES256", "typ": "logout+jwt", "kid": "key-1" })),
        encode(claims)
    );
    let signature: Signature = signing_key().sign(input.as_bytes());

    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

pub fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
}
