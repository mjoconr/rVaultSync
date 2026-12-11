//! One-step invite codes: `rvault-invite:v1:<base64url(json)>`.
//!
//! An invite bundles everything a new device needs to join a vault on this
//! server — the public server URL, a fresh `vault_id` and a bearer token bound
//! to it — into one pasteable string. It never contains a master password or
//! an encryption key (the server never has either), so the apps stay
//! zero-knowledge. The token it carries *is* a credential, though: send an
//! invite over a private channel.
//!
//! Wire format: the prefix `rvault-invite:v1:` followed by the URL-safe,
//! unpadded base64 of compact JSON:
//!
//! ```json
//! {"v":1,"url":"https://sync.example.com","vault_id":"…","token":"…","app":"rcontact","label":"Brother"}
//! ```
//!
//! `app` and `label` are omitted when empty.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::store::valid_id;

/// Prefix shared by every v1 invite code.
pub const INVITE_PREFIX: &str = "rvault-invite:v1:";
/// Payload version understood by this build.
pub const INVITE_VERSION: u8 = 1;

/// Why an invite (or its server URL) was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InviteError {
    /// Not an `rvault-invite:` string at all.
    BadPrefix,
    /// An `rvault-invite:` string of a version this build doesn't know.
    UnsupportedVersion(String),
    /// The base64 or JSON body is damaged.
    Malformed(String),
    /// Server URL is empty, not `https://`, or otherwise unusable.
    BadUrl(String),
    /// `vault_id` is not a valid vault id.
    BadVaultId,
    /// `token` is empty or contains whitespace.
    BadToken,
}

impl std::fmt::Display for InviteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadPrefix => write!(f, "not an invite code (expected \"{INVITE_PREFIX}…\")"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported invite version {v:?}"),
            Self::Malformed(m) => write!(f, "damaged invite code: {m}"),
            Self::BadUrl(m) => write!(f, "{m}"),
            Self::BadVaultId => write!(f, "invite has an invalid vault id"),
            Self::BadToken => write!(f, "invite has an invalid token"),
        }
    }
}

impl std::error::Error for InviteError {}

/// The contents of an invite code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitePayload {
    /// Payload version (always 1 for now).
    pub v: u8,
    /// Public base URL of the sync server, no trailing `/`.
    pub url: String,
    /// The vault the invite joins.
    pub vault_id: String,
    /// Bearer token bound to `vault_id` (a credential!).
    pub token: String,
    /// Which app the vault is for, e.g. `rcontact` / `rvaultwiki`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// Free-text label for whoever the invite is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl std::fmt::Debug for InvitePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvitePayload")
            .field("v", &self.v)
            .field("url", &self.url)
            .field("vault_id", &self.vault_id)
            .field("token", &"<redacted>")
            .field("app", &self.app)
            .field("label", &self.label)
            .finish()
    }
}

/// Normalise a server URL: trimmed, no trailing `/`. Must be `https://`;
/// `http://` is only accepted for `localhost` and `127.0.0.1` (testing).
pub fn normalize_url(raw: &str) -> Result<String, InviteError> {
    let url = raw.trim().trim_end_matches('/');
    let bad = |m: &str| InviteError::BadUrl(format!("invalid server URL {url:?}: {m}"));
    if url.is_empty() {
        return Err(InviteError::BadUrl("server URL is empty".into()));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("contains whitespace"));
    }
    if url.contains(['?', '#']) {
        return Err(bad("must not contain a query or fragment"));
    }
    let lower = url.to_ascii_lowercase();
    let host_part = if let Some(rest) = lower.strip_prefix("https://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or("");
        if host != "localhost" && host != "127.0.0.1" {
            return Err(bad(
                "must start with https:// (http:// is only allowed for localhost / 127.0.0.1)",
            ));
        }
        rest
    } else {
        return Err(bad("must start with https://"));
    };
    let host = host_part.split('/').next().unwrap_or("");
    if host.is_empty() || host.starts_with(':') || host.contains('@') {
        return Err(bad("missing or malformed host"));
    }
    Ok(url.to_string())
}

impl InvitePayload {
    /// Build a v1 payload, normalising the URL and treating blank `app` /
    /// `label` as absent.
    pub fn new(
        url: &str,
        vault_id: &str,
        token: &str,
        app: Option<&str>,
        label: Option<&str>,
    ) -> Result<Self, InviteError> {
        fn non_empty(s: Option<&str>) -> Option<&str> {
            s.map(str::trim).filter(|s| !s.is_empty())
        }
        let p = Self {
            v: INVITE_VERSION,
            url: normalize_url(url)?,
            vault_id: vault_id.to_string(),
            token: token.to_string(),
            app: non_empty(app).map(str::to_string),
            label: non_empty(label).map(str::to_string),
        };
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<(), InviteError> {
        if self.v != INVITE_VERSION {
            return Err(InviteError::UnsupportedVersion(self.v.to_string()));
        }
        if !valid_id(&self.vault_id) {
            return Err(InviteError::BadVaultId);
        }
        if self.token.is_empty() || self.token.chars().any(char::is_whitespace) {
            return Err(InviteError::BadToken);
        }
        Ok(())
    }

    /// The shareable one-line code.
    pub fn encode(&self) -> String {
        // Serialising plain strings/ints cannot fail.
        let json = serde_json::to_vec(self).unwrap_or_default();
        format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
    }

    /// Parse and validate an invite code. Surrounding whitespace (and line
    /// wrapping from a chat app or terminal) is ignored.
    pub fn decode(raw: &str) -> Result<Self, InviteError> {
        let code: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        let Some(body) = code.strip_prefix(INVITE_PREFIX) else {
            return match code.strip_prefix("rvault-invite:") {
                Some(rest) => Err(InviteError::UnsupportedVersion(
                    rest.split(':').next().unwrap_or("").to_string(),
                )),
                None => Err(InviteError::BadPrefix),
            };
        };
        let json = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|e| InviteError::Malformed(e.to_string()))?;
        let mut p: Self =
            serde_json::from_slice(&json).map_err(|e| InviteError::Malformed(e.to_string()))?;
        p.validate()?;
        p.url = normalize_url(&p.url)?;
        p.app = p.app.filter(|s| !s.is_empty());
        p.label = p.label.filter(|s| !s.is_empty());
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str = "550e8400-e29b-41d4-a716-446655440000";

    fn sample() -> InvitePayload {
        InvitePayload::new(
            "https://sync.example.com",
            VAULT,
            "abc123",
            Some("rcontact"),
            Some("Brother"),
        )
        .unwrap()
    }

    #[test]
    fn round_trip() {
        let p = sample();
        let code = p.encode();
        assert!(code.starts_with("rvault-invite:v1:"));
        assert!(!code.contains(['=', '+', '/']), "url-safe, unpadded");
        assert_eq!(InvitePayload::decode(&code).unwrap(), p);
    }

    #[test]
    fn exact_json_shape_and_optional_fields_omitted() {
        let code = sample().encode();
        let json = URL_SAFE_NO_PAD
            .decode(code.strip_prefix(INVITE_PREFIX).unwrap())
            .unwrap();
        assert_eq!(
            String::from_utf8(json).unwrap(),
            format!(
                r#"{{"v":1,"url":"https://sync.example.com","vault_id":"{VAULT}","token":"abc123","app":"rcontact","label":"Brother"}}"#
            )
        );
        let bare = InvitePayload::new("https://s.example", VAULT, "t", None, Some("  ")).unwrap();
        let json = URL_SAFE_NO_PAD
            .decode(bare.encode().strip_prefix(INVITE_PREFIX).unwrap())
            .unwrap();
        let json = String::from_utf8(json).unwrap();
        assert!(!json.contains("app") && !json.contains("label"), "{json}");
        assert_eq!(InvitePayload::decode(&bare.encode()).unwrap(), bare);
    }

    #[test]
    fn decode_trims_whitespace_and_wrapping() {
        let code = sample().encode();
        let (a, b) = code.split_at(40);
        let messy = format!("  \n{a}\r\n{b}\t\n");
        assert_eq!(InvitePayload::decode(&messy).unwrap(), sample());
    }

    #[test]
    fn url_normalisation() {
        let p =
            InvitePayload::new("  https://sync.example.com/// ", VAULT, "t", None, None).unwrap();
        assert_eq!(p.url, "https://sync.example.com");
        for ok in [
            "http://localhost",
            "http://localhost:8787/",
            "http://127.0.0.1:8787",
            "https://sync.example.com/base",
        ] {
            assert!(normalize_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "   ",
            "sync.example.com",
            "http://sync.example.com",
            "http://localhost.evil.com",
            "ftp://x",
            "https://",
            "https:///path",
            "https://user@host",
            "https://a b",
            "https://a.example/?x=1",
            "javascript:alert(1)",
        ] {
            assert!(
                matches!(normalize_url(bad), Err(InviteError::BadUrl(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn rejects_bad_prefix_version_and_body() {
        assert_eq!(
            InvitePayload::decode("hello").unwrap_err(),
            InviteError::BadPrefix
        );
        assert_eq!(
            InvitePayload::decode("").unwrap_err(),
            InviteError::BadPrefix
        );
        let body = sample().encode().replacen("v1", "v2", 1);
        assert_eq!(
            InvitePayload::decode(&body).unwrap_err(),
            InviteError::UnsupportedVersion("v2".into())
        );
        let enc = |json: &str| format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json));
        // Inner version mismatch.
        let e = InvitePayload::decode(&enc(&format!(
            r#"{{"v":2,"url":"https://s.example","vault_id":"{VAULT}","token":"t"}}"#
        )))
        .unwrap_err();
        assert!(matches!(e, InviteError::UnsupportedVersion(_)));
        // Bad URL inside the payload.
        let e = InvitePayload::decode(&enc(&format!(
            r#"{{"v":1,"url":"http://evil.example","vault_id":"{VAULT}","token":"t"}}"#
        )))
        .unwrap_err();
        assert!(matches!(e, InviteError::BadUrl(_)));
        // Bad vault id / token / json / base64.
        let e = InvitePayload::decode(&enc(
            r#"{"v":1,"url":"https://s.example","vault_id":"../x","token":"t"}"#,
        ))
        .unwrap_err();
        assert_eq!(e, InviteError::BadVaultId);
        let e = InvitePayload::decode(&enc(&format!(
            r#"{{"v":1,"url":"https://s.example","vault_id":"{VAULT}","token":""}}"#
        )))
        .unwrap_err();
        assert_eq!(e, InviteError::BadToken);
        assert!(matches!(
            InvitePayload::decode(&enc("not json")),
            Err(InviteError::Malformed(_))
        ));
        assert!(matches!(
            InvitePayload::decode("rvault-invite:v1:!!!"),
            Err(InviteError::Malformed(_))
        ));
    }

    #[test]
    fn debug_redacts_token() {
        let s = format!("{:?}", sample());
        assert!(!s.contains("abc123") && s.contains("redacted"));
    }
}
