//! The claim checks OpenID Connect requires of the tokens a provider issues.

use serde_json::Value;

/// How far a provider's clock may drift from ours, in seconds.
const LEEWAY: i64 = 60;

/// Checks the claims every token from the provider carries: who issued it, who it's for, and
/// when it's valid. OpenID Connect Core 3.1.3.7 requires these.
pub(crate) fn check_claims(claims: &Value, issuer: &str, client_id: &str, now: i64) -> Result<(), String> {
    let iss = claims.get("iss").and_then(Value::as_str);
    if iss != Some(issuer) {
        return Err(format!("was issued by `{}`, not `{issuer}`", iss.unwrap_or("nobody")));
    }

    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(audience)) => vec![audience.as_str()],
        Some(Value::Array(audiences)) => audiences.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !audiences.contains(&client_id) {
        return Err("isn't meant for this application".into());
    }
    let azp = claims.get("azp").and_then(Value::as_str);
    if azp.is_some_and(|azp| azp != client_id) || (audiences.len() > 1 && azp.is_none()) {
        return Err("was authorized for another party".into());
    }

    let Some(issued_at) = claims.get("iat").and_then(Value::as_i64) else {
        return Err("has no `iat`".into());
    };
    if issued_at > now + LEEWAY {
        return Err("was issued in the future".into());
    }
    if claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_some_and(|expires| expires + LEEWAY <= now)
    {
        return Err("has expired".into());
    }
    if claims
        .get("nbf")
        .and_then(Value::as_i64)
        .is_some_and(|not_before| not_before > now + LEEWAY)
    {
        return Err("isn't valid yet".into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn claims() -> Value {
        json!({ "iss": "https://id.test", "aud": "client", "iat": 1_000, "exp": 1_300 })
    }

    #[test]
    fn claims_from_the_issuer_for_this_client_pass() {
        assert_eq!(check_claims(&claims(), "https://id.test", "client", 1_100), Ok(()));
    }

    #[test]
    fn claims_are_refused_for_another_issuer_audience_or_time() {
        let check = |claims: &Value, now| check_claims(claims, "https://id.test", "client", now);

        assert!(check(&claims(), 2_000).unwrap_err().contains("expired"));
        assert!(check(&claims(), 800).unwrap_err().contains("future"));

        let mut other = claims();
        other["iss"] = json!("https://id.test/");
        assert!(check(&other, 1_100).unwrap_err().contains("issued by"));

        let mut other = claims();
        other["aud"] = json!(["someone-else"]);
        assert!(check(&other, 1_100).is_err());

        let mut other = claims();
        other["aud"] = json!(["client", "someone-else"]);
        assert!(check(&other, 1_100).unwrap_err().contains("another party"));
        other["azp"] = json!("client");
        assert_eq!(check(&other, 1_100), Ok(()));

        let mut other = claims();
        other.as_object_mut().unwrap().remove("iat");
        assert!(check(&other, 1_100).is_err());
    }
}
