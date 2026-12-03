//! Kind 4 direct messages and kind 1059 gift wraps (NIP-59) are private: only
//! their recipient, a DM's author and the operator's trusted readers can read
//! them, and they are deleted once their NIP-40 expiration passes.

use nostr_lmdb::Scope;
use nostr_sdk::prelude::*;
use relay_builder::nostr_middleware::{InboundContext, InboundProcessor, NostrMiddleware};
use relay_builder::{Error, RelayDatabase, Result};
use std::collections::HashSet;

pub const PRIVATE_KINDS: [Kind; 2] = [Kind::EncryptedDirectMessage, Kind::GiftWrap];

pub fn is_private(kind: Kind) -> bool {
    PRIVATE_KINDS.contains(&kind)
}

/// Who may read private events.
#[derive(Debug, Clone, Default)]
pub struct PrivateInbox {
    /// Operator services, such as push notifications, that read every private
    /// event. The relay's own key is one only if listed.
    trusted_readers: HashSet<PublicKey>,
}

impl PrivateInbox {
    pub fn new(trusted_readers: impl IntoIterator<Item = PublicKey>) -> Self {
        Self {
            trusted_readers: trusted_readers.into_iter().collect(),
        }
    }

    /// A private event is readable by its `p`-tagged recipient, by the author of
    /// a kind 4 DM and by trusted readers. Nobody else, the relay admin included.
    pub fn can_read(&self, event: &Event, authed: Option<&PublicKey>) -> bool {
        if !is_private(event.kind) {
            return true;
        }
        let Some(pubkey) = authed else {
            return false;
        };
        self.trusted_readers.contains(pubkey)
            || (event.kind == Kind::EncryptedDirectMessage && event.pubkey == *pubkey)
            || event.tags.public_keys().any(|p| p == pubkey)
    }
}

/// Clients such as nostr-tools authenticate only after an `auth-required`
/// reply, so a request that names a private kind gets one instead of a
/// silently empty result.
///
/// # Errors
///
/// Returns `auth-required` when the filter names a private kind and nobody is
/// authenticated.
pub fn verify_filter(filter: &Filter, authed: Option<&PublicKey>) -> Result<()> {
    let names_private = filter
        .kinds
        .as_ref()
        .is_some_and(|kinds| kinds.iter().any(|kind| is_private(*kind)));
    if names_private && authed.is_none() {
        return Err(Error::auth_required(
            "private events are served only to their recipient",
        ));
    }
    Ok(())
}

/// Refuses a private event that has already expired, which relay_builder would
/// store yet never serve. Also refuses a gift wrap that doesn't name exactly one
/// recipient: NIP-59 only asks for routing information, but this relay serves a
/// gift wrap to its `p` tags, every NIP-17 gift wrap has one, and push services
/// notify every `p` tag they find.
///
/// # Errors
///
/// Returns `restricted` for the events above; other kinds always pass.
pub fn validate(event: &Event, now: Timestamp) -> Result<()> {
    if !is_private(event.kind) {
        return Ok(());
    }
    if is_expired(event, now) {
        return Err(Error::restricted("event has expired"));
    }
    if event.kind == Kind::GiftWrap && event.tags.public_keys().count() != 1 {
        return Err(Error::restricted("a gift wrap needs exactly one p tag"));
    }
    Ok(())
}

fn is_expired(event: &Event, now: Timestamp) -> bool {
    event.tags.expiration().is_some_and(|at| *at <= now)
}

/// Negentropy (NIP-77) reads ids and timestamps straight from the store, past
/// every visibility check, so it would reveal private events and private groups.
#[derive(Debug, Clone, Default)]
pub struct NegentropyRefusal;

impl NostrMiddleware<()> for NegentropyRefusal {
    async fn process_inbound<Next>(
        &self,
        ctx: InboundContext<'_, (), Next>,
    ) -> std::result::Result<(), anyhow::Error>
    where
        Next: InboundProcessor<()>,
    {
        let Some(ClientMessage::NegOpen {
            subscription_id, ..
        }) = &ctx.message
        else {
            return ctx.next().await;
        };
        let refusal = RelayMessage::NegErr {
            subscription_id: subscription_id.clone(),
            message: "blocked: negentropy is not supported".into(),
        };
        ctx.send_message(refusal)?;
        Ok(())
    }
}

/// relay_builder never deletes an expired event: it only stops serving it.
/// Reads `page` events at a time, newest first, and returns how many it deleted.
///
/// # Errors
///
/// Returns an error if the store cannot be read or written.
pub async fn delete_expired(db: &RelayDatabase, now: Timestamp, page: usize) -> Result<usize> {
    let mut deleted = 0;
    for scope in db.list_scopes().await? {
        let mut until: Option<Timestamp> = None;
        loop {
            let mut filter = Filter::new().kinds(PRIVATE_KINDS).limit(page);
            if let Some(until) = until {
                filter = filter.until(until);
            }
            let events = db.query(vec![filter], &scope).await?;
            let Some(oldest) = events.iter().map(|event| event.created_at).min() else {
                break;
            };
            if events.len() < page {
                deleted += delete_ids(db, &scope, expired_ids(events.iter(), now)).await?;
                break;
            }
            // A full page may stop partway through its oldest second, so that
            // second is read whole; the next page starts just before it.
            let mut expired =
                expired_ids(events.iter().filter(|event| event.created_at > oldest), now);
            let second = Filter::new()
                .kinds(PRIVATE_KINDS)
                .since(oldest)
                .until(oldest);
            expired.extend(expired_ids(
                db.query(vec![second], &scope).await?.iter(),
                now,
            ));
            deleted += delete_ids(db, &scope, expired).await?;
            let Some(before) = oldest.as_secs().checked_sub(1) else {
                break;
            };
            until = Some(Timestamp::from(before));
        }
    }
    Ok(deleted)
}

fn expired_ids<'a>(events: impl Iterator<Item = &'a Event>, now: Timestamp) -> Vec<EventId> {
    events
        .filter(|event| is_expired(event, now))
        .map(|event| event.id)
        .collect()
}

async fn delete_ids(db: &RelayDatabase, scope: &Scope, ids: Vec<EventId>) -> Result<usize> {
    let count = ids.len();
    if count > 0 {
        db.delete(Filter::new().ids(ids), scope)
            .await
            .map_err(|e| Error::database(e.to_string()))?;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::setup_test;

    fn private_event(kind: Kind, recipients: &[PublicKey]) -> Event {
        EventBuilder::new(kind, "ciphertext")
            .tags(recipients.iter().map(|p| Tag::public_key(*p)))
            .sign_with_keys(&Keys::generate())
            .unwrap()
    }

    #[tokio::test]
    async fn only_the_recipient_a_dm_author_and_trusted_readers_can_read() {
        let (sender, recipient, stranger, push) = (
            Keys::generate(),
            Keys::generate(),
            Keys::generate(),
            Keys::generate(),
        );
        let to_recipient = |kind| {
            EventBuilder::new(kind, "ciphertext")
                .tag(Tag::public_key(recipient.public_key()))
                .sign_with_keys(&sender)
                .unwrap()
        };
        let (wrap, dm) = (
            to_recipient(Kind::GiftWrap),
            to_recipient(Kind::EncryptedDirectMessage),
        );
        let note = EventBuilder::text_note("hi").sign(&sender).await.unwrap();
        let inbox = PrivateInbox::new([push.public_key()]);

        for event in [&wrap, &dm] {
            assert!(inbox.can_read(event, Some(&recipient.public_key())));
            assert!(inbox.can_read(event, Some(&push.public_key())));
            assert!(!inbox.can_read(event, Some(&stranger.public_key())));
            assert!(!inbox.can_read(event, None));
            // Trust is opt-in: by default nobody but the recipient reads.
            assert!(!PrivateInbox::default().can_read(event, Some(&push.public_key())));
        }
        assert!(inbox.can_read(&dm, Some(&sender.public_key())));
        assert!(!inbox.can_read(&wrap, Some(&sender.public_key())));
        assert!(inbox.can_read(&note, None));
    }

    #[test]
    fn requests_naming_private_kinds_need_auth() {
        let me = Keys::generate().public_key();
        for kind in PRIVATE_KINDS {
            let filter = Filter::new().kinds([Kind::TextNote, kind]);
            let err = verify_filter(&filter, None).unwrap_err();
            assert!(matches!(err, Error::AuthRequired { .. }));
            assert!(verify_filter(&filter, Some(&me)).is_ok());
        }
        // Kindless filters stay open; per-event visibility hides private events.
        assert!(verify_filter(&Filter::new().pubkey(me), None).is_ok());
        assert!(verify_filter(&Filter::new().kind(Kind::TextNote), None).is_ok());
    }

    #[test]
    fn gift_wraps_need_exactly_one_recipient() {
        let (a, b) = (Keys::generate().public_key(), Keys::generate().public_key());
        let now = Timestamp::now();
        assert!(validate(&private_event(Kind::GiftWrap, &[a]), now).is_ok());
        for recipients in [&[][..], &[a, b][..]] {
            let err = validate(&private_event(Kind::GiftWrap, recipients), now);
            assert!(matches!(err.unwrap_err(), Error::Restricted { .. }));
            // Kind 4 and public events are accepted exactly as before.
            let dm = private_event(Kind::EncryptedDirectMessage, recipients);
            assert!(validate(&dm, now).is_ok());
            let note = private_event(Kind::TextNote, recipients);
            assert!(validate(&note, now).is_ok());
        }
    }

    #[test]
    fn expired_private_events_are_refused() {
        let recipient = Keys::generate().public_key();
        let now = Timestamp::from(1_000_000);
        let expiring = |kind: Kind, at: u64| {
            EventBuilder::new(kind, "ciphertext")
                .tags([
                    Tag::public_key(recipient),
                    Tag::expiration(Timestamp::from(at)),
                ])
                .sign_with_keys(&Keys::generate())
                .unwrap()
        };
        for kind in PRIVATE_KINDS {
            for at in [now.as_secs() - 60, now.as_secs()] {
                let err = validate(&expiring(kind, at), now).unwrap_err();
                assert!(matches!(err, Error::Restricted { .. }));
            }
            assert!(validate(&expiring(kind, now.as_secs() + 60), now).is_ok());
        }
        // Other kinds are left to relay_builder's NIP-40 handling.
        let note = expiring(Kind::TextNote, now.as_secs() - 60);
        assert!(validate(&note, now).is_ok());
    }

    #[tokio::test]
    async fn deletes_only_expired_private_events_across_pages_and_scopes() {
        let (_tmp, db, _admin) = setup_test().await;
        let recipient = Keys::generate().public_key();
        let now = Timestamp::now();
        let at = |offset: i64| Timestamp::from((now.as_secs() as i64 + offset) as u64);
        let event = |kind: Kind, created: i64, expires: Option<i64>| {
            let mut tags = vec![Tag::public_key(recipient)];
            tags.extend(expires.map(|offset| Tag::expiration(at(offset))));
            EventBuilder::new(kind, "ciphertext")
                .tags(tags)
                .custom_created_at(at(created))
                .sign_with_keys(&Keys::generate())
                .unwrap()
        };

        // With pages of 2, a second holding three live events and, last in id
        // order, an expired one is fully read only by the whole-second query.
        let mut kept: Vec<Event> = (0..3)
            .map(|_| event(Kind::GiftWrap, -500, Some(3600)))
            .collect();
        let last_id = kept.iter().map(|e| e.id).max().unwrap();
        let hidden = std::iter::repeat_with(|| event(Kind::GiftWrap, -500, Some(-60)))
            .find(|e| e.id > last_id)
            .unwrap();
        kept.push(event(Kind::EncryptedDirectMessage, -2000, None));
        kept.push(
            EventBuilder::text_note("public")
                .tag(Tag::expiration(at(-60)))
                .sign_with_keys(&Keys::generate())
                .unwrap(),
        );
        let mut expired: Vec<Event> = (0..4)
            .map(|_| event(Kind::GiftWrap, -1000, Some(-60)))
            .collect();
        expired.push(event(Kind::EncryptedDirectMessage, -1500, Some(-60)));
        expired.push(hidden);
        for e in kept.iter().chain(&expired) {
            db.save_event(e, &Scope::Default).await.unwrap();
        }
        let named = Scope::named("cards").unwrap();
        db.save_event(&event(Kind::GiftWrap, -10, Some(-1)), &named)
            .await
            .unwrap();

        assert_eq!(delete_expired(&db, now, 2).await.unwrap(), 7);

        let mut left: Vec<_> = db
            .query(vec![Filter::new()], &Scope::Default)
            .await
            .unwrap()
            .iter()
            .map(|e| e.id)
            .collect();
        let mut want: Vec<_> = kept.iter().map(|e| e.id).collect();
        left.sort();
        want.sort();
        assert_eq!(left, want);
        assert!(db
            .query(vec![Filter::new()], &named)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(delete_expired(&db, now, 2).await.unwrap(), 0);
    }
}
