//! The social login driver every OpenID Connect provider is registered with.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};

use laravel::auth::social::{self, Driver, Email, Profile, Tokens};
use laravel::config::Config;
use serde_json::Value;

use crate::config::ProviderConfig;
use crate::discovery::Issuer;
use crate::jwt;

/// Claims that describe the ID token rather than the user. The user info endpoint never replaces
/// them, since only the ID token's are checked.
const TOKEN_CLAIMS: [&str; 10] = [
    "iss",
    "sub",
    "aud",
    "azp",
    "exp",
    "iat",
    "nbf",
    "nonce",
    "auth_time",
    "sid",
];

pub(crate) struct OpenIdDriver {
    issuer: Arc<Issuer>,
    client_id: Option<String>,
    scopes: Vec<&'static str>,
    user_info: bool,
}

impl OpenIdDriver {
    pub(crate) fn new(issuer: Arc<Issuer>, provider: &ProviderConfig, config: &Config) -> Self {
        Self {
            client_id: config
                .social
                .client(issuer.provider().as_str())
                .map(|client| client.client_id.clone()),
            scopes: provider.all_scopes().into_iter().map(intern).collect(),
            user_info: provider.user_info,
            issuer,
        }
    }

    /// An endpoint from discovery. Before discovery first succeeds there's none, so the login fails
    /// with a `502` while discovery starts in the background for the next attempt...
    fn endpoint(&self, endpoint: impl Fn(&crate::Metadata) -> &String) -> String {
        if let Some(metadata) = self.issuer.metadata() {
            return endpoint(&metadata).clone();
        }

        tracing::warn!(
            "{} hasn't been discovered yet; discovering {} now",
            self.issuer.provider(),
            self.issuer.url()
        );
        self.issuer.discover_in_background();
        String::new()
    }
}

impl Driver for OpenIdDriver {
    fn authorize_url(&self) -> String {
        self.endpoint(|metadata| &metadata.authorization_endpoint)
    }

    fn token_url(&self) -> String {
        self.endpoint(|metadata| &metadata.token_endpoint)
    }

    fn scopes(&self) -> &[&str] {
        &self.scopes
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, social::Error> {
        let metadata = self.issuer.ensure().await?;
        let client_id = self
            .client_id
            .as_deref()
            .ok_or_else(|| self.issuer.error("has no client ID"))?;

        // The ID token came straight from the token endpoint over TLS, which OpenID Connect Core
        // 3.1.3.7 accepts in place of checking its signature...
        let mut claims = tokens.id_token()?;
        jwt::check_claims(&claims, &metadata.issuer, client_id, now())
            .map_err(|problem| self.issuer.error(format!("the ID token {problem}")))?;
        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|subject| !subject.is_empty())
            .ok_or_else(|| self.issuer.error("the ID token has no `sub`"))?
            .to_owned();

        if self.user_info
            && let Some(url) = &metadata.userinfo_endpoint
        {
            let info = tokens.user_info(url).await?;
            if info.id != subject {
                return Err(self.issuer.error("the user info is for another user than the ID token"));
            }
            merge_user_info(&mut claims, info.raw);
        }

        Ok(Profile {
            id: subject,
            name: string(&claims, "name"),
            nickname: string(&claims, "preferred_username"),
            email: string(&claims, "email").map(|address| Email {
                address,
                verified: claims.get("email_verified") == Some(&Value::Bool(true)),
            }),
            avatar: string(&claims, "picture"),
            raw: claims,
        })
    }
}

/// Adds the user info's claims to the ID token's, where they're fresher, keeping the ID token's own.
fn merge_user_info(claims: &mut Value, info: Value) {
    let (Some(claims), Value::Object(info)) = (claims.as_object_mut(), info) else {
        return;
    };
    for (name, value) in info {
        if !TOKEN_CLAIMS.contains(&name.as_str()) {
            claims.insert(name, value);
        }
    }
}

fn string(claims: &Value, name: &str) -> Option<String> {
    claims.get(name)?.as_str().map(str::to_owned)
}

pub(crate) fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// A scope as the `'static` string the `Driver` trait lends out. Each distinct scope is leaked
/// once, so building an application per test doesn't leak more...
fn intern(scope: String) -> &'static str {
    static SCOPES: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut scopes = SCOPES.get_or_init(Mutex::default).lock().expect("scopes lock");
    if let Some(interned) = scopes.get(scope.as_str()) {
        return interned;
    }

    let interned: &'static str = scope.leak();
    scopes.insert(interned);
    interned
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn user_info_adds_claims_without_replacing_the_tokens_own() {
        let mut claims = json!({ "sub": "1", "iss": "https://id.test", "email": "old@example.com" });

        merge_user_info(
            &mut claims,
            json!({ "sub": "2", "iss": "https://evil.test", "email": "new@example.com", "roles": ["admin"] }),
        );

        assert_eq!(
            claims,
            json!({ "sub": "1", "iss": "https://id.test", "email": "new@example.com", "roles": ["admin"] })
        );
    }
}
