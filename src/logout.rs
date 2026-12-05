//! RP-initiated logout, which sends the browser to the provider's end session endpoint.

use laravel::auth::social::Provider;
use laravel::http::{Redirect, Request};
use url::Url;

use crate::discovery::issuer;

/// Starts a logout at the provider, after the application has logged the user out itself.
///
/// ```ignore
/// use laravel::auth::Auth;
/// use laravel::prelude::*;
///
/// use crate::models::User;
///
/// pub async fn destroy(auth: Auth<User>, request: Request) -> laravel::Result<Redirect> {
///     auth.logout().await?;
///
///     laravel_openid_connect::logout("acme").return_to("/").redirect(&request).await
/// }
/// ```
pub fn logout(provider: impl Into<Provider>) -> PendingLogout {
    PendingLogout {
        provider: provider.into(),
        return_to: None,
        id_token_hint: None,
        state: None,
    }
}

/// A pending logout at a provider. [`logout`] returns one.
#[derive(Debug, Clone)]
#[must_use = "a pending logout does nothing until `redirect()` builds it"]
pub struct PendingLogout {
    provider: Provider,
    return_to: Option<String>,
    id_token_hint: Option<String>,
    state: Option<String>,
}

impl PendingLogout {
    /// Where the provider sends the browser afterward, instead of the provider's
    /// `{PROVIDER}_POST_LOGOUT_REDIRECT_URI`. A path is relative to the application's URL, and the
    /// URL must be registered with the provider.
    pub fn return_to(mut self, url: impl Into<String>) -> Self {
        self.return_to = Some(url.into());
        self
    }

    /// The ID token the provider issued at login, which proves to it which client and user the
    /// logout is for. Without one, a provider may ask the user to confirm and ignore `return_to`.
    pub fn id_token_hint(mut self, id_token: impl Into<String>) -> Self {
        self.id_token_hint = Some(id_token.into());
        self
    }

    /// A value the provider passes back to the `return_to` URL.
    pub fn state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }

    /// Sends the browser to the provider's end session endpoint, or straight to `return_to` when
    /// the provider has none. An Inertia visit gets a `409` with `X-Inertia-Location`, so the
    /// browser leaves with a full page load.
    ///
    /// # Errors
    ///
    /// Fails with a `404` when no OpenID Connect provider is registered under the name, and with a
    /// `502` when the provider can't be discovered.
    pub async fn redirect(self, request: &Request) -> laravel::Result<Redirect> {
        let issuer = issuer(self.provider.clone()).await?;
        let metadata = issuer.ensure().await?;
        let config = laravel::config();
        let return_to = self
            .return_to
            .or_else(|| {
                config
                    .section::<crate::OpenIdConnectConfig>()
                    .providers
                    .get(self.provider.as_str())
                    .and_then(|provider| provider.post_logout_redirect.clone())
            })
            .map(|url| laravel::url::to(&url));

        let Some(endpoint) = &metadata.end_session_endpoint else {
            return Ok(Redirect::to(return_to.unwrap_or_else(|| laravel::url::to("/"))));
        };
        let mut url =
            Url::parse(endpoint).map_err(|error| issuer.error(format!("invalid end session endpoint: {error}")))?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(client) = config.social.client(self.provider.as_str()) {
                query.append_pair("client_id", &client.client_id);
            }
            if let Some(hint) = &self.id_token_hint {
                query.append_pair("id_token_hint", hint);
            }
            if let Some(return_to) = &return_to {
                query.append_pair("post_logout_redirect_uri", return_to);
            }
            if let Some(state) = &self.state {
                query.append_pair("state", state);
            }
        }

        Ok(leave_for(request, url.into()))
    }
}

fn leave_for(request: &Request, url: String) -> Redirect {
    if request.header("x-inertia").is_some() {
        return Redirect::to(url.clone())
            .status(409)
            .with_header("x-inertia-location", url);
    }

    Redirect::to(url)
}
