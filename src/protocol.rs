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
                latest_seq: None
            })
            .unwrap(),
            r#"{"error":"unauthorized","latest_seq":null}"#
        );
        assert_eq!(
            serde_json::to_string(&ErrorResponse {
                error: "conflict".into(),
                latest_seq: Some(4)
            })
            .unwrap(),
            r#"{"error":"conflict","latest_seq":4}"#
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
