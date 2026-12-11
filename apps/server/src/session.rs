//! Browser sessions for the admin UI.
//!
//! An admin signs in with their `Admin:Tokens:<actor>` token once and gets a
//! session cookie: `<expires_ms>.<actor, base64url>.<HMAC-SHA256, base64url>`.
//! The HMAC key is random per process, so a restart signs everyone out and no
//! extra secret is needed. The cookie is `HttpOnly` and `SameSite=Strict`, and
//! `Secure` unless `Admin:SecureCookie` is `false`.
//!
//! Requests that change state with a cookie must also send the
//! [`CSRF_HEADER`]: a cross-site form cannot set a custom header, and a
//! cross-site `fetch` with one needs a CORS preflight this server never grants.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rustnx::web::{CookieOptions, format_set_cookie, parse_cookie_values};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const COOKIE_NAME: &str = "airlock_session";
/// Header a cookie-authenticated request that changes state must carry.
pub const CSRF_HEADER: &str = "x-airlock-request";
/// How long a session lasts.
pub const SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1_000;

#[derive(Clone)]
pub struct Sessions {
    key: [u8; 32],
    secure: bool,
}

impl Sessions {
    /// Sessions signed with a fresh random key.
    pub fn new(secure: bool) -> Result<Self, getrandom::Error> {
        let mut key = [0_u8; 32];
        getrandom::getrandom(&mut key)?;
        Ok(Self { key, secure })
    }

    #[cfg(test)]
    fn with_key(key: [u8; 32]) -> Self {
        Self { key, secure: true }
    }

    /// Cookie value for `actor`, valid until `now_ms + SESSION_TTL_MS`.
    #[must_use]
    pub fn issue(&self, actor: &str, now_ms: i64) -> (String, i64) {
        let expires_ms = now_ms.saturating_add(SESSION_TTL_MS);
        let payload = format!("{expires_ms}.{}", URL_SAFE_NO_PAD.encode(actor));
        let signature = URL_SAFE_NO_PAD.encode(self.sign(&payload));
        (format!("{payload}.{signature}"), expires_ms)
    }

    /// The actor of a valid, unexpired cookie value.
    #[must_use]
    pub fn verify(&self, value: &str, now_ms: i64) -> Option<String> {
        let (payload, signature) = value.rsplit_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        mac.verify_slice(&signature).ok()?;

        let (expires_ms, actor) = payload.split_once('.')?;
        if now_ms >= expires_ms.parse::<i64>().ok()? {
            return None;
        }
        String::from_utf8(URL_SAFE_NO_PAD.decode(actor).ok()?).ok()
    }

    /// The session cookie value from a `Cookie` header, if any.
    #[must_use]
    pub fn from_cookie_header(cookie_header: Option<&str>) -> Option<&str> {
        parse_cookie_values(cookie_header?, COOKIE_NAME)
            .into_iter()
            .next()
    }

    /// `Set-Cookie` that stores `value`.
    #[must_use]
    pub fn set_cookie(&self, value: &str) -> String {
        format_set_cookie(
            COOKIE_NAME,
            value,
            &self.cookie_options(SESSION_TTL_MS / 1_000),
        )
    }

    /// `Set-Cookie` that removes the session.
    #[must_use]
    pub fn clear_cookie(&self) -> String {
        format_set_cookie(COOKIE_NAME, "", &self.cookie_options(0))
    }

    fn cookie_options(&self, max_age_secs: i64) -> CookieOptions {
        // Defaults: Path=/, HttpOnly, SameSite=Strict.
        let mut options = CookieOptions::default();
        options.secure = self.secure;
        options.max_age_secs = Some(max_age_secs);
        options
    }

    fn mac(&self) -> HmacSha256 {
        HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key length")
    }

    fn sign(&self, payload: &str) -> Vec<u8> {
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_and_verifies_until_expiry() {
        let sessions = Sessions::with_key([7; 32]);
        let (value, expires_ms) = sessions.issue("rifki", 1_000);
        assert_eq!(expires_ms, 1_000 + SESSION_TTL_MS);
        assert_eq!(sessions.verify(&value, 1_001).as_deref(), Some("rifki"));
        assert_eq!(sessions.verify(&value, expires_ms), None);
    }

    #[test]
    fn rejects_tampering_and_other_keys() {
        let sessions = Sessions::with_key([7; 32]);
        let (value, _) = sessions.issue("rifki", 1_000);

        let forged_actor = value.replacen(
            &URL_SAFE_NO_PAD.encode("rifki"),
            &URL_SAFE_NO_PAD.encode("admin"),
            1,
        );
        assert_eq!(sessions.verify(&forged_actor, 1_001), None);

        let (payload, signature) = value.rsplit_once('.').unwrap();
        let (_, rest) = payload.split_once('.').unwrap();
        let extended = format!("{}.{rest}.{signature}", i64::MAX);
        assert_eq!(sessions.verify(&extended, 1_001), None);

        assert_eq!(Sessions::with_key([8; 32]).verify(&value, 1_001), None);
        for garbage in ["", "a", "a.b", "a.b.c", "1.cmlma2k.!!"] {
            assert_eq!(sessions.verify(garbage, 1_001), None, "{garbage}");
        }
    }

    #[test]
    fn cookie_attributes() {
        let sessions = Sessions::with_key([7; 32]);
        let set = sessions.set_cookie("v");
        for attribute in [
            "airlock_session=v",
            "HttpOnly",
            "SameSite=Strict",
            "Secure",
            "Path=/",
        ] {
            assert!(set.contains(attribute), "{set}");
        }
        assert!(sessions.clear_cookie().contains("Max-Age=0"));

        let insecure = Sessions {
            key: [7; 32],
            secure: false,
        };
        assert!(!insecure.set_cookie("v").contains("Secure"));
    }

    #[test]
    fn reads_the_cookie_among_others() {
        assert_eq!(
            Sessions::from_cookie_header(Some("a=1; airlock_session=xyz; b=2")),
            Some("xyz")
        );
        assert_eq!(Sessions::from_cookie_header(Some("a=1")), None);
        assert_eq!(Sessions::from_cookie_header(None), None);
    }
}
