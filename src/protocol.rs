//! Wire types shared by every rVaultSync client (rContact, rVaultWiki, …).
//!
//! These are byte-for-byte JSON compatible with the `sync` module of
//! `rcontact-core` v0.3.x and `rvaultwiki-core`: same field names, same
//! order, `StoredEnvelope` flattens its envelope, and `ErrorResponse`
//! serialises `latest_seq` as `null` when absent. Do **not** rename or
//! reorder fields — existing clients depend on them.
//!
//! * `GET  /health`
//! * `GET  /v1/vaults/{vault_id}/pull?since={seq}[&limit={n}]` → [`PullResponse`]
//! * `POST /v1/vaults/{vault_id}/push` with [`PushRequest`] → [`PushResponse`],
//!   or **409** with [`ErrorResponse`] if any pushed record changed on the
//!   server after `base_seq` (optimistic concurrency — the client pulls,
//!   merges and retries).

use serde::{Deserialize, Serialize};

/// One encrypted record version. The server never sees plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub record_id: String,
    pub device_id: String,
    pub updated_at: i64,
    pub deleted: bool,
    /// Base64 ciphertext (empty for tombstones).
    pub ciphertext: String,
}

/// An [`Envelope`] plus the server-assigned, per-server monotonic sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredEnvelope {
    pub seq: i64,
    #[serde(flatten)]
    pub envelope: Envelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRequest {
    /// Highest server seq this client has pulled and merged.
    pub base_seq: i64,
    pub envelopes: Vec<Envelope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushResponse {
    pub accepted: usize,
    pub latest_seq: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PullResponse {
    pub envelopes: Vec<StoredEnvelope>,
    pub latest_seq: i64,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
    #[serde(default)]
    pub latest_seq: Option<i64>,
    /// Human-readable detail for machine-readable errors such as `token_revoked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Present on `vault_wiped` so a client can confirm which vault to delete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    /// Millisecond Unix timestamp of a vault wipe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wiped_at: Option<i64>,
}

/// `GET /v1/vaults/{vault_id}/status` — cheap check-in for role and wipe state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatusResponse {
    pub vault_id: String,
    pub status: String,
    pub role: String,
    pub token_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

/// `DELETE /v1/vaults/{vault_id}` — owner wipe of a shared vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WipeVaultResponse {
    pub vault_id: String,
    pub status: String,
    pub wiped_at: i64,
}

/// `POST /v1/vaults` — provision a vault with a creator token.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateVaultRequest {
    /// Optional client-supplied vault id (1–128 chars of `A-Z a-z 0-9 - _`).
    /// When omitted the server generates a UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    /// Optional label stored on the issued owner token (e.g. `"Alice's iPhone"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Owner credentials returned once when a vault is provisioned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateVaultResponse {
    pub vault_id: String,
    pub token: String,
    pub token_id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

/// `POST /v1/vaults/{vault_id}/invites` — mint a one-time member invite.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateInviteRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Lifetime in seconds (60 … 30 days). Default: 7 days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateInviteResponse {
    pub invite_id: String,
    pub vault_id: String,
    pub code: String,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

/// `POST /v1/invites/redeem` — exchange a member invite for a member token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemInviteRequest {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemInviteResponse {
    pub vault_id: String,
    pub token: String,
    pub token_id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

/// `POST /v1/vaults/{vault_id}/tokens` — mint a member token directly.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MintMemberRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintMemberResponse {
    pub vault_id: String,
    pub token: String,
    pub token_id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

/// Token metadata returned to a vault owner (never the secret).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenMeta {
    pub id: String,
    pub label: String,
    pub role: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListTokensResponse {
    pub tokens: Vec<TokenMeta>,
}

/// Member-invite metadata (never the code).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteMeta {
    pub id: String,
    pub label: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub redeemed_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListInvitesResponse {
    pub invites: Vec<InviteMeta>,
}

/// Inner member invite recorded when a bundle is created.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleInviteRef {
    pub vault_id: String,
    pub invite_id: String,
}

/// `POST /v1/invite-bundles` — creator token reserves a personal vault.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateBundleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Lifetime in seconds (60 … 7 days). Default: 48 hours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<BundleInviteRef>,
}

/// Bundle id and `server_secret` returned once at creation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBundleResponse {
    pub id: String,
    pub server_secret: String,
    pub expires_at: i64,
}

/// Argon2id parameters stored with a bundle payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleKdf {
    pub alg: String,
    /// Memory cost in KiB.
    pub m: i64,
    pub t: i64,
    pub p: i64,
}

/// `PUT /v1/invite-bundles/payload` — upload ciphertext once.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadBundlePayloadRequest {
    pub id: String,
    pub ciphertext: String,
    pub salt: String,
    pub kdf: BundleKdf,
    pub auth_hash: String,
}

/// Bundle metadata returned to the owning creator (never secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleMeta {
    pub id: String,
    pub app: String,
    pub label: String,
    pub state: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub attempts: i64,
    pub has_payload: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_vault_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListBundlesResponse {
    pub bundles: Vec<BundleMeta>,
}

/// `POST /v1/invite-bundles/revoke` — close a bundle by id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeBundleRequest {
    pub id: String,
}

/// `POST /v1/invite-bundles/params` — salt and KDF for a joining member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleParamsRequest {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleParamsResponse {
    pub salt: String,
    pub kdf: BundleKdf,
    pub expires_at: i64,
}

/// `POST /v1/invite-bundles/redeem` — prove the password and provision a vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemBundleRequest {
    pub id: String,
    pub auth_key: String,
    pub token_hash: String,
    pub retry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedeemBundleResponse {
    pub vault_id: String,
    pub ciphertext: String,
    pub server_secret: String,
}

/// `POST /v1/invite-bundles/confirm` — finish joining and drop stored secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmBundleRequest {
    pub id: String,
    pub retry_hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Envelope {
        Envelope {
            record_id: "rec-1".into(),
            device_id: "dev-1".into(),
            updated_at: 1_700_000_000_000,
            deleted: false,
            ciphertext: "AAEC".into(),
        }
    }

    /// Golden JSON: exactly what rContact v0.3.x / rVaultWiki clients emit and expect.
    #[test]
    fn json_is_byte_for_byte_compatible() {
        let push = PushRequest {
            base_seq: 7,
            envelopes: vec![env()],
        };
        assert_eq!(
            serde_json::to_string(&push).unwrap(),
            r#"{"base_seq":7,"envelopes":[{"record_id":"rec-1","device_id":"dev-1","updated_at":1700000000000,"deleted":false,"ciphertext":"AAEC"}]}"#
        );
        let pull = PullResponse {
            envelopes: vec![StoredEnvelope {
                seq: 3,
                envelope: env(),
            }],
            latest_seq: 3,
            has_more: false,
        };
        assert_eq!(
            serde_json::to_string(&pull).unwrap(),
            r#"{"envelopes":[{"seq":3,"record_id":"rec-1","device_id":"dev-1","updated_at":1700000000000,"deleted":false,"ciphertext":"AAEC"}],"latest_seq":3,"has_more":false}"#
        );
        assert_eq!(
            serde_json::to_string(&PushResponse {
                accepted: 2,
                latest_seq: 9
            })
            .unwrap(),
            r#"{"accepted":2,"latest_seq":9}"#
        );
        assert_eq!(
            serde_json::to_string(&ErrorResponse {
                error: "unauthorized".into(),
                latest_seq: None,
                message: None,
                vault_id: None,
                wiped_at: None,
            })
            .unwrap(),
            r#"{"error":"unauthorized","latest_seq":null}"#
        );
        assert_eq!(
            serde_json::to_string(&ErrorResponse {
                error: "conflict".into(),
                latest_seq: Some(4),
                message: None,
                vault_id: None,
                wiped_at: None,
            })
            .unwrap(),
            r#"{"error":"conflict","latest_seq":4}"#
        );
        assert_eq!(
            serde_json::to_string(&ErrorResponse {
                error: "token_revoked".into(),
                latest_seq: None,
                message: Some("this vault sync token has been revoked".into()),
                vault_id: None,
                wiped_at: None,
            })
            .unwrap(),
            r#"{"error":"token_revoked","latest_seq":null,"message":"this vault sync token has been revoked"}"#
        );
        assert_eq!(
            serde_json::to_string(&ErrorResponse {
                error: "vault_wiped".into(),
                latest_seq: None,
                message: None,
                vault_id: Some("vault-a".into()),
                wiped_at: Some(1_700_000_000_000),
            })
            .unwrap(),
            r#"{"error":"vault_wiped","latest_seq":null,"vault_id":"vault-a","wiped_at":1700000000000}"#
        );
        assert_eq!(
            serde_json::to_string(&VaultStatusResponse {
                vault_id: "vault-a".into(),
                status: "active".into(),
                role: "member".into(),
                token_id: "abcd".into(),
                label: "Phone".into(),
            })
            .unwrap(),
            r#"{"vault_id":"vault-a","status":"active","role":"member","token_id":"abcd","label":"Phone"}"#
        );
    }

    #[test]
    fn json_round_trips_and_tolerates_missing_latest_seq() {
        let s = r#"{"seq":5,"record_id":"r","device_id":"d","updated_at":1,"deleted":true,"ciphertext":""}"#;
        let st: StoredEnvelope = serde_json::from_str(s).unwrap();
        assert_eq!(st.seq, 5);
        assert!(st.envelope.deleted);
        assert_eq!(serde_json::to_string(&st).unwrap(), s);
        let e: ErrorResponse = serde_json::from_str(r#"{"error":"x"}"#).unwrap();
        assert_eq!(e.latest_seq, None);
    }
}
