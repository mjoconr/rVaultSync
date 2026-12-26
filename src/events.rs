//! Zero-knowledge live-update hub behind `GET /v1/vaults/{vault_id}/events`.
//!
//! Push wake-ups carry only a vault's newest `seq` and how many envelopes a
//! push committed: never ciphertext, record ids or device ids. Control events
//! (`token_revoked`, `vault_wiped`) tell a listener to drop the local vault.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::broadcast;

/// Per-vault channel capacity. A listener that falls further behind than this
/// gets a single catch-up `update` with the latest `seq` instead.
const CHANNEL_CAPACITY: usize = 64;

/// What subscribers learn when a push commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultEvent {
    /// The vault's newest `seq` after the push.
    pub seq: i64,
    /// Number of envelopes the push committed (≥ 1).
    pub count: usize,
}

/// Events delivered on a vault's live-update channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveEvent {
    /// A push committed; clients should pull.
    Update(VaultEvent),
    /// One member token was revoked. Listeners filter on `token_id`.
    TokenRevoked { token_id: String },
    /// The owner (or an administrator) wiped the vault for every client.
    VaultWiped,
}

type Channels = HashMap<String, broadcast::Sender<LiveEvent>>;

/// In-memory fan-out of [`LiveEvent`]s, one lazily-created channel per vault.
/// A channel disappears as soon as its last subscriber goes away, so idle
/// vaults never leak memory.
#[derive(Default)]
pub struct EventHub {
    channels: Mutex<Channels>,
}

impl EventHub {
    fn lock(&self) -> std::sync::MutexGuard<'_, Channels> {
        // The map is always left consistent, so a poisoned lock is still usable.
        self.channels.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start listening to `vault_id`. Dropping the returned [`Subscription`]
    /// releases the vault's channel if it was the last listener.
    pub fn subscribe(self: &Arc<Self>, vault_id: &str) -> Subscription {
        let rx = self
            .lock()
            .entry(vault_id.to_string())
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0)
            .subscribe();
        Subscription {
            rx: Some(rx),
            hub: Arc::clone(self),
            vault_id: vault_id.to_string(),
        }
    }

    /// Tell every active listener of `vault_id`. Does nothing (and allocates
    /// nothing) when nobody listens.
    pub fn publish(&self, vault_id: &str, event: VaultEvent) {
        self.publish_live(vault_id, LiveEvent::Update(event));
    }

    /// Notify listeners that `token_id` was revoked. Each SSE connection
    /// ignores the event unless it authenticated with that token.
    pub fn publish_token_revoked(&self, vault_id: &str, token_id: &str) {
        self.publish_live(
            vault_id,
            LiveEvent::TokenRevoked {
                token_id: token_id.to_string(),
            },
        );
    }

    /// Notify every listener of `vault_id` that the vault was wiped.
    pub fn publish_vault_wiped(&self, vault_id: &str) {
        self.publish_live(vault_id, LiveEvent::VaultWiped);
    }

    fn publish_live(&self, vault_id: &str, event: LiveEvent) {
        let mut channels = self.lock();
        let Some(tx) = channels.get(vault_id) else {
            return;
        };
        if tx.send(event).is_err() || tx.receiver_count() == 0 {
            channels.remove(vault_id);
        }
    }

    fn release(&self, vault_id: &str) {
        let mut channels = self.lock();
        if channels
            .get(vault_id)
            .is_some_and(|tx| tx.receiver_count() == 0)
        {
            channels.remove(vault_id);
        }
    }

    /// Number of vaults with at least one open channel (for tests / metrics).
    pub fn active_vaults(&self) -> usize {
        self.lock().len()
    }
}

/// A live listener on one vault.
pub struct Subscription {
    rx: Option<broadcast::Receiver<LiveEvent>>,
    hub: Arc<EventHub>,
    vault_id: String,
}

impl Subscription {
    /// Next event, or `Err(Lagged)` if this listener missed some.
    pub async fn recv(&mut self) -> Result<LiveEvent, broadcast::error::RecvError> {
        match self.rx.as_mut() {
            Some(rx) => rx.recv().await,
            None => Err(broadcast::error::RecvError::Closed),
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        // Drop the receiver first so `receiver_count()` is accurate.
        self.rx.take();
        self.hub.release(&self.vault_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delivers_only_to_the_same_vault() {
        let hub = Arc::new(EventHub::default());
        let mut a = hub.subscribe("a");
        let mut b = hub.subscribe("b");
        hub.publish("a", VaultEvent { seq: 5, count: 2 });
        assert_eq!(
            a.recv().await.unwrap(),
            LiveEvent::Update(VaultEvent { seq: 5, count: 2 })
        );
        hub.publish("b", VaultEvent { seq: 9, count: 1 });
        assert_eq!(
            b.recv().await.unwrap(),
            LiveEvent::Update(VaultEvent { seq: 9, count: 1 })
        );
    }

    #[tokio::test]
    async fn token_revoked_and_vault_wiped_reach_listeners() {
        let hub = Arc::new(EventHub::default());
        let mut a = hub.subscribe("a");
        hub.publish_token_revoked("a", "tok-1");
        assert_eq!(
            a.recv().await.unwrap(),
            LiveEvent::TokenRevoked {
                token_id: "tok-1".into()
            }
        );
        hub.publish_vault_wiped("a");
        assert_eq!(a.recv().await.unwrap(), LiveEvent::VaultWiped);
    }

    #[test]
    fn idle_vaults_are_released() {
        let hub = Arc::new(EventHub::default());
        hub.publish("nobody", VaultEvent { seq: 1, count: 1 });
        assert_eq!(hub.active_vaults(), 0);
        let s1 = hub.subscribe("v");
        let s2 = hub.subscribe("v");
        assert_eq!(hub.active_vaults(), 1);
        drop(s1);
        assert_eq!(hub.active_vaults(), 1);
        drop(s2);
        assert_eq!(hub.active_vaults(), 0);
    }

    #[tokio::test]
    async fn slow_listener_sees_lagged() {
        let hub = Arc::new(EventHub::default());
        let mut s = hub.subscribe("v");
        for seq in 0..(CHANNEL_CAPACITY as i64 + 10) {
            hub.publish("v", VaultEvent { seq, count: 1 });
        }
        assert!(matches!(
            s.recv().await,
            Err(broadcast::error::RecvError::Lagged(_))
        ));
    }
}
