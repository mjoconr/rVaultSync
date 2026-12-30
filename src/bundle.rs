//! One-code member invite bundles.
//!
//! A creator token reserves one personal vault and records the inner member
//! invites. The encrypted payload is uploaded once. Secrets stay off list
//! responses and logs.

use rand::Rng;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use crate::store::{
    self, clean_app, clean_label, from_hex32, get_creator_token, get_member_invite, now_ms,
    random_hex32, to_hex, valid_id, AdminError, AdminResult,
};

/// Default bundle lifetime: 48 hours.
pub const DEFAULT_BUNDLE_TTL_MS: i64 = 48 * 60 * 60 * 1000;
/// Longest bundle lifetime: 7 days.
pub const MAX_BUNDLE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// Shortest bundle lifetime: 1 minute.
pub const MIN_BUNDLE_TTL_MS: i64 = 60_000;
/// Max open bundles one creator may hold at once.
pub const MAX_OPEN_BUNDLES_PER_CREATOR: i64 = 32;
/// Max inner member invites recorded on one bundle.
pub const MAX_INNER_INVITES: usize = 32;
/// Argon2id memory cost floor, in KiB (64 MiB).
pub const KDF_M_MIN: i64 = 64 * 1024;
/// Argon2id memory cost ceiling, in KiB (256 MiB).
pub const KDF_M_MAX: i64 = 256 * 1024;
/// Argon2id time cost floor.
pub const KDF_T_MIN: i64 = 3;
/// Argon2id time cost ceiling.
pub const KDF_T_MAX: i64 = 10;
/// Argon2id parallelism floor.
pub const KDF_P_MIN: i64 = 1;
/// Argon2id parallelism ceiling.
pub const KDF_P_MAX: i64 = 4;
/// Minimum salt length in bytes.
pub const SALT_MIN_LEN: usize = 16;
/// Maximum salt length in bytes.
pub const SALT_MAX_LEN: usize = 64;
/// Failed password proofs that burn a bundle.
pub const MAX_BUNDLE_ATTEMPTS: i64 = 5;
/// Default Argon2id parameters returned for unknown or closed ids.
pub const DEFAULT_KDF_M: i64 = KDF_M_MIN;
pub const DEFAULT_KDF_T: i64 = KDF_T_MIN;
pub const DEFAULT_KDF_P: i64 = KDF_P_MIN;

/// Bundle lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleState {
    Open,
    Issued,
    Confirmed,
    Burned,
    Revoked,
    Expired,
}

impl BundleState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Issued => "issued",
            Self::Confirmed => "confirmed",
            Self::Burned => "burned",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(Self::Open),
            "issued" => Some(Self::Issued),
            "confirmed" => Some(Self::Confirmed),
            "burned" => Some(Self::Burned),
            "revoked" => Some(Self::Revoked),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    fn holds_reservation(self) -> bool {
        matches!(self, Self::Open)
    }
}

/// One inner member invite recorded on a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleInviteRef {
    pub vault_id: String,
    pub invite_id: String,
}

/// Public metadata for one bundle. Never includes secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleInfo {
    pub id: String,
    pub creator_id: String,
    pub app: String,
    pub label: String,
    pub state: BundleState,
    pub created_at: i64,
    pub expires_at: i64,
    pub attempts: i64,
    pub issued_at: Option<i64>,
    pub closed_at: Option<i64>,
    pub personal_vault_id: Option<String>,
    pub has_payload: bool,
}

/// Freshly created bundle. `server_secret` is shown once.
pub struct NewBundle {
    pub info: BundleInfo,
    pub server_secret: Zeroizing<String>,
}

impl std::fmt::Debug for NewBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewBundle")
            .field("info", &self.info)
            .field("server_secret", &"<redacted>")
            .finish()
    }
}

/// Payload upload from the creating app.
pub struct PayloadUpload<'a> {
    pub ciphertext: &'a [u8],
    pub salt: &'a [u8],
    pub kdf_alg: &'a str,
    pub kdf_m: i64,
    pub kdf_t: i64,
    pub kdf_p: i64,
    pub auth_hash: &'a str,
}

fn random_bundle_id() -> String {
    let mut raw = [0u8; 16];
    store::sys_rng().fill_bytes(&mut raw);
    to_hex(&raw)
}

/// Open, unexpired bundles that still reserve one personal vault.
pub fn open_bundle_reservations(conn: &Connection, creator_id: &str) -> AdminResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM invite_bundles
         WHERE creator_id = ?1 AND state = 'open' AND expires_at > ?2",
        params![creator_id, now_ms()],
        |r| r.get(0),
    )?)
}

fn row_to_info(r: &rusqlite::Row<'_>) -> rusqlite::Result<BundleInfo> {
    let state_s: String = r.get(4)?;
    let salt: Option<Vec<u8>> = r.get(11)?;
    Ok(BundleInfo {
        id: r.get(0)?,
        creator_id: r.get(1)?,
        app: r.get(2)?,
        label: r.get(3)?,
        state: BundleState::parse(&state_s).unwrap_or(BundleState::Revoked),
        created_at: r.get(5)?,
        expires_at: r.get(6)?,
        attempts: r.get(7)?,
        issued_at: r.get(8)?,
        closed_at: r.get(9)?,
        personal_vault_id: r.get(10)?,
        has_payload: salt.is_some(),
    })
}

const BUNDLE_INFO_COLS: &str =
    "id, creator_id, app, label, state, created_at, expires_at, attempts,
     issued_at, closed_at, personal_vault_id, salt";

pub fn get_bundle(conn: &Connection, id: &str) -> AdminResult<Option<BundleInfo>> {
    Ok(conn
        .query_row(
            &format!("SELECT {BUNDLE_INFO_COLS} FROM invite_bundles WHERE id = ?1"),
            params![id],
            row_to_info,
        )
        .optional()?)
}

/// Bundles owned by `creator_id`, newest first. Never includes secrets.
pub fn list_bundles(conn: &Connection, creator_id: &str) -> AdminResult<Vec<BundleInfo>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {BUNDLE_INFO_COLS} FROM invite_bundles WHERE creator_id = ?1
         ORDER BY created_at DESC"
    ))?;
    let rows = stmt
        .query_map(params![creator_id], row_to_info)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// All bundles, newest first. Admin CLI only. Never includes secrets.
pub fn list_all_bundles(conn: &Connection) -> AdminResult<Vec<BundleInfo>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {BUNDLE_INFO_COLS} FROM invite_bundles ORDER BY created_at DESC"
    ))?;
    let rows = stmt
        .query_map([], row_to_info)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn count_open_bundles(conn: &Connection, creator_id: &str) -> AdminResult<i64> {
    open_bundle_reservations(conn, creator_id)
}

fn validate_kdf(alg: &str, m: i64, t: i64, p: i64) -> AdminResult<()> {
    if !alg.eq_ignore_ascii_case("argon2id") {
        return Err(AdminError::InvalidMeta(
            "kdf algorithm must be argon2id".into(),
        ));
    }
    if !(KDF_M_MIN..=KDF_M_MAX).contains(&m) {
        return Err(AdminError::InvalidMeta(format!(
            "kdf m must be between {KDF_M_MIN} and {KDF_M_MAX} KiB"
        )));
    }
    if !(KDF_T_MIN..=KDF_T_MAX).contains(&t) {
        return Err(AdminError::InvalidMeta(format!(
            "kdf t must be between {KDF_T_MIN} and {KDF_T_MAX}"
        )));
    }
    if !(KDF_P_MIN..=KDF_P_MAX).contains(&p) {
        return Err(AdminError::InvalidMeta(format!(
            "kdf p must be between {KDF_P_MIN} and {KDF_P_MAX}"
        )));
    }
    Ok(())
}

fn parse_hash32(hex: &str) -> AdminResult<[u8; 32]> {
    from_hex32(hex).ok_or_else(|| AdminError::InvalidMeta("hash must be 64 hex characters".into()))
}

fn revoke_inner_invites(conn: &Connection, bundle_id: &str) -> AdminResult<()> {
    let mut stmt =
        conn.prepare("SELECT vault_id, invite_id FROM invite_bundle_invites WHERE bundle_id = ?1")?;
    let rows = stmt
        .query_map(params![bundle_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);
    let now = now_ms();
    for (vault_id, invite_id) in rows {
        conn.execute(
            "UPDATE member_invites SET revoked_at = ?3
             WHERE id = ?1 AND vault_id = ?2 AND redeemed_at IS NULL AND revoked_at IS NULL",
            params![invite_id, vault_id, now],
        )?;
    }
    Ok(())
}

fn wipe_bundle_secrets(conn: &Connection, bundle_id: &str) -> AdminResult<()> {
    conn.execute(
        "UPDATE invite_bundles SET salt = NULL, kdf_m = NULL, kdf_t = NULL, kdf_p = NULL,
             auth_hash = NULL, server_secret = NULL, ciphertext = NULL,
             retry_hash = NULL, token_hash = NULL
         WHERE id = ?1",
        params![bundle_id],
    )?;
    Ok(())
}

/// Close a bundle, delete stored secrets, and revoke unredeemed inner invites.
pub fn close_bundle(
    conn: &Connection,
    bundle_id: &str,
    state: BundleState,
) -> AdminResult<BundleInfo> {
    let info =
        get_bundle(conn, bundle_id)?.ok_or_else(|| AdminError::InviteNotFound(bundle_id.into()))?;
    if matches!(
        info.state,
        BundleState::Confirmed | BundleState::Burned | BundleState::Revoked | BundleState::Expired
    ) {
        return Err(AdminError::InviteAlreadyClosed(info.id));
    }
    let now = now_ms();
    conn.execute(
        "UPDATE invite_bundles SET state = ?2, closed_at = ?3 WHERE id = ?1",
        params![bundle_id, state.as_str(), now],
    )?;
    wipe_bundle_secrets(conn, bundle_id)?;
    revoke_inner_invites(conn, bundle_id)?;
    get_bundle(conn, bundle_id)?.ok_or_else(|| AdminError::InviteNotFound(bundle_id.into()))
}

/// Create a bundle for `creator_id`. Reserves one personal vault against quota.
pub fn create_bundle(
    conn: &mut Connection,
    creator_id: &str,
    app: &str,
    label: &str,
    expires_in_secs: Option<i64>,
    invites: &[BundleInviteRef],
) -> AdminResult<NewBundle> {
    let creator = get_creator_token(conn, creator_id)?
        .ok_or_else(|| AdminError::CreatorTokenNotFound(creator_id.into()))?;
    if !creator.is_active() {
        return Err(AdminError::Forbidden("creator token is not active".into()));
    }
    let app = clean_app(app)?;
    let label = clean_label(label)?;
    if invites.len() > MAX_INNER_INVITES {
        return Err(AdminError::LimitReached(
            "too many inner invites on one bundle".into(),
        ));
    }
    let ttl_ms = match expires_in_secs {
        Some(secs) if secs > 0 => secs.saturating_mul(1000),
        Some(_) => {
            return Err(AdminError::InvalidMeta(
                "expires_in_secs must be positive".into(),
            ))
        }
        None => DEFAULT_BUNDLE_TTL_MS,
    };
    if !(MIN_BUNDLE_TTL_MS..=MAX_BUNDLE_TTL_MS).contains(&ttl_ms) {
        return Err(AdminError::InvalidMeta(format!(
            "bundle lifetime must be between {MIN_BUNDLE_TTL_MS} and {MAX_BUNDLE_TTL_MS} ms"
        )));
    }
    let now = now_ms();
    let expires_at = now + ttl_ms;
    if count_open_bundles(conn, creator_id)? >= MAX_OPEN_BUNDLES_PER_CREATOR {
        return Err(AdminError::LimitReached(
            "too many open invite bundles for this creator".into(),
        ));
    }
    if let Some(max) = creator.max_vaults {
        let reserved = open_bundle_reservations(conn, creator_id)?;
        if creator.vaults_created + reserved >= max {
            return Err(AdminError::QuotaExceeded(
                "creator token vault quota reached".into(),
            ));
        }
    }
    for inv in invites {
        if !valid_id(&inv.vault_id) || !valid_id(&inv.invite_id) {
            return Err(AdminError::InvalidMeta("invalid inner invite id".into()));
        }
        let info = get_member_invite(conn, &inv.invite_id)?
            .ok_or_else(|| AdminError::InviteNotFound(inv.invite_id.clone()))?;
        if info.vault_id != inv.vault_id {
            return Err(AdminError::InviteNotFound(inv.invite_id.clone()));
        }
        if !info.is_open() {
            return Err(AdminError::InviteAlreadyClosed(info.id));
        }
        if info.expires_at < expires_at {
            return Err(AdminError::InvalidMeta(
                "inner invite expires before the bundle".into(),
            ));
        }
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if count_open_bundles(&tx, creator_id)? >= MAX_OPEN_BUNDLES_PER_CREATOR {
        return Err(AdminError::LimitReached(
            "too many open invite bundles for this creator".into(),
        ));
    }
    let creator = get_creator_token(&tx, creator_id)?
        .ok_or_else(|| AdminError::CreatorTokenNotFound(creator_id.into()))?;
    if let Some(max) = creator.max_vaults {
        let reserved = open_bundle_reservations(&tx, creator_id)?;
        if creator.vaults_created + reserved >= max {
            return Err(AdminError::QuotaExceeded(
                "creator token vault quota reached".into(),
            ));
        }
    }
    let id = random_bundle_id();
    let server_secret = random_hex32();
    tx.execute(
        "INSERT INTO invite_bundles
             (id, creator_id, app, label, state, server_secret, created_at, expires_at, attempts)
         VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7, 0)",
        params![
            id,
            creator_id,
            app,
            label,
            server_secret.as_str(),
            now,
            expires_at
        ],
    )?;
    for inv in invites {
        tx.execute(
            "INSERT INTO invite_bundle_invites (bundle_id, vault_id, invite_id)
             VALUES (?1, ?2, ?3)",
            params![id, inv.vault_id, inv.invite_id],
        )?;
    }
    tx.commit()?;
    let info = get_bundle(conn, &id)?.expect("just inserted");
    Ok(NewBundle {
        info,
        server_secret,
    })
}

fn owned_open_bundle(
    conn: &Connection,
    creator_id: &str,
    bundle_id: &str,
) -> AdminResult<BundleInfo> {
    let info =
        get_bundle(conn, bundle_id)?.ok_or_else(|| AdminError::InviteNotFound(bundle_id.into()))?;
    if info.creator_id != creator_id {
        return Err(AdminError::InviteNotFound(bundle_id.into()));
    }
    Ok(info)
}

/// Upload the encrypted payload once. Only the owning creator may do this.
pub fn upload_payload(
    conn: &mut Connection,
    creator_id: &str,
    bundle_id: &str,
    upload: PayloadUpload<'_>,
) -> AdminResult<BundleInfo> {
    validate_kdf(upload.kdf_alg, upload.kdf_m, upload.kdf_t, upload.kdf_p)?;
    if upload.salt.len() < SALT_MIN_LEN || upload.salt.len() > SALT_MAX_LEN {
        return Err(AdminError::InvalidMeta(format!(
            "salt must be {SALT_MIN_LEN} to {SALT_MAX_LEN} bytes"
        )));
    }
    if upload.ciphertext.is_empty() {
        return Err(AdminError::InvalidMeta("ciphertext is empty".into()));
    }
    let auth_hash = parse_hash32(upload.auth_hash)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let info = owned_open_bundle(&tx, creator_id, bundle_id)?;
    if info.state != BundleState::Open || info.expires_at <= now_ms() {
        return Err(AdminError::InviteAlreadyClosed(info.id));
    }
    if info.has_payload {
        return Err(AdminError::InviteAlreadyClosed(info.id));
    }
    let updated = tx.execute(
        "UPDATE invite_bundles
         SET salt = ?2, kdf_m = ?3, kdf_t = ?4, kdf_p = ?5, auth_hash = ?6, ciphertext = ?7
         WHERE id = ?1 AND creator_id = ?8 AND state = 'open' AND salt IS NULL",
        params![
            bundle_id,
            upload.salt,
            upload.kdf_m,
            upload.kdf_t,
            upload.kdf_p,
            to_hex(&auth_hash),
            upload.ciphertext,
            creator_id
        ],
    )?;
    if updated != 1 {
        return Err(AdminError::InviteAlreadyClosed(bundle_id.into()));
    }
    tx.commit()?;
    get_bundle(conn, bundle_id)?.ok_or_else(|| AdminError::InviteNotFound(bundle_id.into()))
}

/// Revoke a bundle owned by `creator_id`. Anyone else sees not found.
pub fn revoke_bundle(
    conn: &mut Connection,
    creator_id: &str,
    bundle_id: &str,
) -> AdminResult<BundleInfo> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let info = owned_open_bundle(&tx, creator_id, bundle_id)?;
    if !info.state.holds_reservation() && info.state != BundleState::Issued {
        return Err(AdminError::InviteAlreadyClosed(info.id));
    }
    if matches!(
        info.state,
        BundleState::Confirmed | BundleState::Burned | BundleState::Revoked | BundleState::Expired
    ) {
        return Err(AdminError::InviteAlreadyClosed(info.id));
    }
    let closed = close_bundle(&tx, bundle_id, BundleState::Revoked)?;
    tx.commit()?;
    Ok(closed)
}

/// Admin revoke of any bundle by id.
pub fn admin_revoke_bundle(conn: &mut Connection, bundle_id: &str) -> AdminResult<BundleInfo> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let info =
        get_bundle(&tx, bundle_id)?.ok_or_else(|| AdminError::InviteNotFound(bundle_id.into()))?;
    if matches!(
        info.state,
        BundleState::Confirmed | BundleState::Burned | BundleState::Revoked | BundleState::Expired
    ) {
        return Err(AdminError::InviteAlreadyClosed(info.id));
    }
    let closed = close_bundle(&tx, bundle_id, BundleState::Revoked)?;
    tx.commit()?;
    Ok(closed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_memory_db;
    use crate::store::{create_creator_token, create_member_invite, create_token};

    fn setup() -> (rusqlite::Connection, String, String, String) {
        let conn = open_memory_db().unwrap();
        let creator = create_creator_token(&conn, "admin", None, Some(2)).unwrap();
        let owner = create_token(&conn, "shared-a", "Owner").unwrap();
        let invite = create_member_invite(
            &conn,
            "shared-a",
            "Pat",
            Some(MAX_BUNDLE_TTL_MS),
            &owner.info.id,
        )
        .unwrap();
        (conn, creator.info.id, invite.info.vault_id, invite.info.id)
    }

    #[test]
    fn create_upload_list_and_revoke_bundle() {
        let (mut conn, creator_id, vault_id, invite_id) = setup();
        let created = create_bundle(
            &mut conn,
            &creator_id,
            " rCamMonitor ",
            " Pat laptop ",
            None,
            &[BundleInviteRef {
                vault_id: vault_id.clone(),
                invite_id: invite_id.clone(),
            }],
        )
        .unwrap();
        assert_eq!(created.info.id.len(), 32);
        assert_eq!(created.info.app, "rCamMonitor");
        assert_eq!(created.info.label, "Pat laptop");
        assert_eq!(created.info.state, BundleState::Open);
        assert!(!created.info.has_payload);
        assert_eq!(created.server_secret.len(), 64);
        assert!(!format!("{created:?}").contains(&*created.server_secret));

        let salt = [7u8; 16];
        let ct = b"ciphertext-bytes";
        let auth = "ab".repeat(32);
        upload_payload(
            &mut conn,
            &creator_id,
            &created.info.id,
            PayloadUpload {
                ciphertext: ct,
                salt: &salt,
                kdf_alg: "argon2id",
                kdf_m: KDF_M_MIN,
                kdf_t: KDF_T_MIN,
                kdf_p: KDF_P_MIN,
                auth_hash: &auth,
            },
        )
        .unwrap();
        assert!(upload_payload(
            &mut conn,
            &creator_id,
            &created.info.id,
            PayloadUpload {
                ciphertext: ct,
                salt: &salt,
                kdf_alg: "argon2id",
                kdf_m: KDF_M_MIN,
                kdf_t: KDF_T_MIN,
                kdf_p: KDF_P_MIN,
                auth_hash: &auth,
            },
        )
        .is_err());

        let listed = list_bundles(&conn, &creator_id).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].has_payload);
        let dump = format!("{listed:?}");
        assert!(!dump.contains("ciphertext-bytes"));
        assert!(!dump.contains(&*created.server_secret));

        let other = create_creator_token(&conn, "other", None, None).unwrap();
        assert!(matches!(
            revoke_bundle(&mut conn, &other.info.id, &created.info.id),
            Err(AdminError::InviteNotFound(_))
        ));
        let closed = revoke_bundle(&mut conn, &creator_id, &created.info.id).unwrap();
        assert_eq!(closed.state, BundleState::Revoked);
        let invite = get_member_invite(&conn, &invite_id).unwrap().unwrap();
        assert!(invite.revoked_at.is_some());
        let secret: Option<String> = conn
            .query_row(
                "SELECT server_secret FROM invite_bundles WHERE id = ?1",
                params![created.info.id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(secret.is_none());
    }

    #[test]
    fn kdf_and_quota_are_enforced() {
        let (mut conn, creator_id, vault_id, invite_id) = setup();
        let created = create_bundle(
            &mut conn,
            &creator_id,
            "rCamMonitor",
            "Pat",
            None,
            &[BundleInviteRef {
                vault_id,
                invite_id,
            }],
        )
        .unwrap();
        let salt = [1u8; 16];
        let auth = "cd".repeat(32);
        for (alg, m, t, p) in [
            ("argon2i", KDF_M_MIN, 3, 1),
            ("argon2id", KDF_M_MIN - 1, 3, 1),
            ("argon2id", KDF_M_MIN, 2, 1),
            ("argon2id", KDF_M_MIN, 3, 0),
            ("argon2id", KDF_M_MAX + 1, 3, 1),
        ] {
            assert!(upload_payload(
                &mut conn,
                &creator_id,
                &created.info.id,
                PayloadUpload {
                    ciphertext: b"ct",
                    salt: &salt,
                    kdf_alg: alg,
                    kdf_m: m,
                    kdf_t: t,
                    kdf_p: p,
                    auth_hash: &auth,
                },
            )
            .is_err());
        }
        assert!(upload_payload(
            &mut conn,
            &creator_id,
            &created.info.id,
            PayloadUpload {
                ciphertext: b"ct",
                salt: &[1u8; 8],
                kdf_alg: "argon2id",
                kdf_m: KDF_M_MIN,
                kdf_t: 3,
                kdf_p: 1,
                auth_hash: &auth,
            },
        )
        .is_err());

        // Quota is 2: one open bundle leaves room for one more reservation.
        create_bundle(&mut conn, &creator_id, "rCamMonitor", "Two", None, &[]).unwrap();
        assert!(matches!(
            create_bundle(&mut conn, &creator_id, "rCamMonitor", "Three", None, &[]),
            Err(AdminError::QuotaExceeded(_))
        ));
        assert!(matches!(
            crate::store::provision_vault(&mut conn, &creator_id, None, ""),
            Err(AdminError::QuotaExceeded(_))
        ));
    }
}
