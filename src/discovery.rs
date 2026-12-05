//! OpenID Connect Discovery: each provider's endpoints and signing keys, fetched from its issuer
//! and kept in memory.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use laravel::auth::social::{self, Provider};
use laravel::http::client;
use serde::Deserialize;

use crate::jwt::{Jwk, JwkSet};

/// How long a key set may be reused before an unknown `kid` refetches it, so a burst of forged
/// tokens can't make every request fetch the keys again...
const KEYS_REFETCH_AFTER: Duration = Duration::from_secs(60);

/// What a provider's discovery document says about it.
#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub backchannel_logout_supported: bool,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
}

/// One provider's issuer, with what discovery last found there.
#[derive(Debug)]
pub struct Issuer {
    provider: Provider,
    url: String,
    metadata: RwLock<Option<Arc<Metadata>>>,
    keys: RwLock<Option<(Arc<JwkSet>, Instant)>>,
    discovering: AtomicBool,
}

impl Issuer {
    pub(crate) fn new(provider: Provider, url: impl Into<String>) -> Self {
        Self {
            provider,
            url: url.into(),
            metadata: RwLock::new(None),
            keys: RwLock::new(None),
            discovering: AtomicBool::new(false),
        }
    }

    /// The provider's name.
    #[must_use]
    pub fn provider(&self) -> &Provider {
        &self.provider
    }

    /// The issuer identifier, as configured.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// What discovery last found, or `None` before it first succeeds.
    #[must_use]
    pub fn metadata(&self) -> Option<Arc<Metadata>> {
        self.metadata.read().expect("discovery lock").clone()
    }

    /// The discovery document, fetched now if it hasn't been yet.
    ///
    /// # Errors
    ///
    /// Fails like [`discover`](Self::discover).
    pub async fn ensure(&self) -> Result<Arc<Metadata>, social::Error> {
        match self.metadata() {
            Some(metadata) => Ok(metadata),
            None => self.discover().await,
        }
    }

    /// Fetches the discovery document from `{issuer}/.well-known/openid-configuration` and keeps
    /// it, replacing what an earlier discovery found.
    ///
    /// # Errors
    ///
    /// Fails with [`social::Error::Provider`] when the issuer can't be reached, its document
    /// can't be read, or the document names another issuer (OpenID Connect Discovery 4.3).
    pub async fn discover(&self) -> Result<Arc<Metadata>, social::Error> {
        let url = format!("{}/.well-known/openid-configuration", self.url.trim_end_matches('/'));
        let metadata: Metadata = client::get(&url)
            .accept_json()
            .ensure_successful()
            .send()
            .await
            .and_then(|response| response.json())
            .map_err(|error| self.error(format!("couldn't read the discovery document at {url}: {error}")))?;
        if metadata.issuer != self.url {
            return Err(self.error(format!(
                "the discovery document names the issuer `{}`, not `{}`",
                metadata.issuer, self.url
            )));
        }

        let metadata = Arc::new(metadata);
        *self.metadata.write().expect("discovery lock") = Some(metadata.clone());
        Ok(metadata)
    }

    /// Starts a discovery in the background, unless one is running, for the synchronous parts of
    /// a login that can't wait for it.
    pub(crate) fn discover_in_background(self: &Arc<Self>) {
        if self.discovering.swap(true, Ordering::AcqRel) {
            return;
        }
        let issuer = self.clone();
        let started = laravel::task::background(async move {
            let discovered = issuer.discover().await;
            issuer.discovering.store(false, Ordering::Release);
            discovered.map(|_| ()).map_err(Into::into)
        });
        if started.is_err() {
            self.discovering.store(false, Ordering::Release);
        }
    }

    /// The key that signed a token with this `kid` and `alg`. A key the cached set lacks refetches
    /// the set, at most once a minute, since providers rotate their keys.
    pub(crate) async fn key(&self, kid: Option<&str>, alg: &str) -> Result<Jwk, social::Error> {
        let cached = self.keys.read().expect("keys lock").clone();
        if let Some((keys, fetched_at)) = &cached {
            if let Some(key) = keys.find(kid, alg) {
                return Ok(key.clone());
            }
            if fetched_at.elapsed() < KEYS_REFETCH_AFTER {
                return Err(self.unknown_key(kid));
            }
        }

        let keys = self.fetch_keys().await?;
        keys.find(kid, alg).cloned().ok_or_else(|| self.unknown_key(kid))
    }

    async fn fetch_keys(&self) -> Result<Arc<JwkSet>, social::Error> {
        let metadata = self.ensure().await?;
        let keys: JwkSet = client::get(&metadata.jwks_uri)
            .accept_json()
            .ensure_successful()
            .send()
            .await
            .and_then(|response| response.json())
            .map_err(|error| self.error(format!("couldn't read the keys at {}: {error}", metadata.jwks_uri)))?;

        let keys = Arc::new(keys);
        *self.keys.write().expect("keys lock") = Some((keys.clone(), Instant::now()));
        Ok(keys)
    }

    fn unknown_key(&self, kid: Option<&str>) -> social::Error {
        self.error(format!("has no signing key `{}`", kid.unwrap_or("without a kid")))
    }

    pub(crate) fn error(&self, message: impl std::fmt::Display) -> social::Error {
        social::Error::Provider(format!("{}: {message}", self.provider))
    }
}

/// Every OpenID Connect provider's issuer, by provider name. The service provider registers it in
/// the container.
#[derive(Debug, Default)]
pub struct Issuers(pub(crate) BTreeMap<Provider, Arc<Issuer>>);

impl Issuers {
    /// The provider's issuer, or `None` when it isn't an OpenID Connect provider.
    #[must_use]
    pub fn get(&self, provider: &Provider) -> Option<&Arc<Issuer>> {
        self.0.get(provider)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Issuer>> {
        self.0.values()
    }
}

/// The OpenID Connect provider's issuer.
///
/// # Errors
///
/// Fails with [`social::Error::UnknownProvider`], a `404`, when no OpenID Connect provider is
/// registered under the name.
pub async fn issuer(provider: impl Into<Provider>) -> laravel::Result<Arc<Issuer>> {
    let provider = provider.into();
    let issuers = laravel::resolve::<Issuers>().await?;

    issuers
        .get(&provider)
        .cloned()
        .ok_or_else(|| social::Error::UnknownProvider(provider).into())
}

/// Discovers every provider again, as the `openid-connect:discover` tick does in the server and
/// queue workers. One provider failing doesn't stop the others.
pub(crate) async fn refresh(issuers: laravel::container::Inject<Issuers>) -> laravel::Result<()> {
    for issuer in issuers.iter() {
        if let Err(error) = issuer.discover().await {
            laravel::report(error);
        }
    }

    Ok(())
}
