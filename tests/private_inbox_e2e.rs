//! Private events over a real websocket: only their recipient and trusted
//! readers read them, clients that wait for `auth-required` (nostr-tools) are
//! told to log in, and expired ones are refused and deleted.

// See src/lib.rs: a release build lays out the relay's connection future here too.
#![recursion_limit = "256"]

use futures_util::{SinkExt, StreamExt};
use groups_relay::{config, groups::Groups, server, RelayDatabase};
use nostr_lmdb::Scope;
use nostr_sdk::prelude::*;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_tungstenite::{connect_async, tungstenite::Message, MaybeTlsStream, WebSocketStream};

struct Conn {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    challenge: Option<String>,
}

impl Conn {
    async fn open(url: &str) -> Self {
        let (ws, _) = connect_async(url).await.unwrap();
        Self {
            ws,
            challenge: None,
        }
    }

    async fn send(&mut self, message: ClientMessage<'_>) {
        self.ws
            .send(Message::text(message.as_json()))
            .await
            .unwrap();
    }

    /// Next relay message within `wait`, remembering AUTH challenges.
    async fn next_within(&mut self, wait: Duration) -> Option<RelayMessage<'static>> {
        loop {
            let frame = tokio::time::timeout(wait, self.ws.next()).await.ok()?;
            let Message::Text(text) = frame.unwrap().unwrap() else {
                continue;
            };
            let message = RelayMessage::from_json(text.as_str()).unwrap();
            if let RelayMessage::Auth { challenge } = &message {
                self.challenge = Some(challenge.to_string());
                continue;
            }
            return Some(message);
        }
    }

    async fn recv(&mut self) -> RelayMessage<'static> {
        self.next_within(Duration::from_secs(5))
            .await
            .expect("relay sent nothing")
    }

    async fn auth(&mut self, keys: &Keys, url: &str) {
        while self.challenge.is_none() {
            let frame = tokio::time::timeout(Duration::from_secs(5), self.ws.next())
                .await
                .expect("no AUTH challenge");
            if let Message::Text(text) = frame.unwrap().unwrap() {
                if let RelayMessage::Auth { challenge } =
                    RelayMessage::from_json(text.as_str()).unwrap()
                {
                    self.challenge = Some(challenge.to_string());
                }
            }
        }
        let challenge = self.challenge.clone().unwrap();
        let event = EventBuilder::auth(challenge, RelayUrl::parse(url).unwrap())
            .sign_with_keys(keys)
            .unwrap();
        self.send(ClientMessage::auth(event)).await;
        assert!(matches!(
            self.recv().await,
            RelayMessage::Ok { status: true, .. }
        ));
    }

    async fn req(&mut self, id: &str, filter: Filter) -> (Vec<EventId>, Option<String>) {
        self.send(ClientMessage::req(SubscriptionId::new(id), vec![filter]))
            .await;
        let mut ids = Vec::new();
        loop {
            match self.recv().await {
                RelayMessage::Event { event, .. } => ids.push(event.id),
                RelayMessage::EndOfStoredEvents(_) => return (ids, None),
                RelayMessage::Closed { message, .. } => return (ids, Some(message.to_string())),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    async fn publish(&mut self, event: &Event) -> (bool, String) {
        self.send(ClientMessage::event(event.clone())).await;
        match self.recv().await {
            RelayMessage::Ok {
                status, message, ..
            } => (status, message.to_string()),
            other => panic!("unexpected {other:?}"),
        }
    }

    async fn neg_open(&mut self, filter: Filter) -> String {
        self.send(ClientMessage::neg_open(
            SubscriptionId::new("neg"),
            filter,
            EMPTY_SET_NEGENTROPY_MESSAGE.to_string(),
        ))
        .await;
        match self.recv().await {
            RelayMessage::NegErr { message, .. } => message.to_string(),
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// What a client holding no events sends to start a negentropy (v1) sync. The
/// pinned relay_builder drops this message, so an unblocked NEG-OPEN fails to
/// parse today; a real one keeps the test meaningful once that is fixed.
const EMPTY_SET_NEGENTROPY_MESSAGE: &str = "6100000200";

fn expiring_at(kind: Kind, author: &Keys, recipients: &[PublicKey], at: Timestamp) -> Event {
    let mut tags: Vec<Tag> = recipients.iter().map(|p| Tag::public_key(*p)).collect();
    tags.push(Tag::expiration(at));
    EventBuilder::new(kind, "ciphertext")
        .tags(tags)
        .sign_with_keys(author)
        .unwrap()
}

fn seconds_from_now(seconds: i64) -> Timestamp {
    Timestamp::from((Timestamp::now().as_secs() as i64 + seconds) as u64)
}

fn private_event(kind: Kind, author: &Keys, recipients: &[PublicKey]) -> Event {
    expiring_at(kind, author, recipients, seconds_from_now(3600))
}

fn gift_wrap(recipient: &PublicKey) -> Event {
    private_event(Kind::GiftWrap, &Keys::generate(), &[*recipient])
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn settings(port: u16, private_events: config::PrivateEventsSettings) -> config::Settings {
    config::Settings {
        relay_url: format!("ws://localhost:{port}"),
        local_addr: format!("127.0.0.1:{port}"),
        admin_keys: vec![],
        websocket: Default::default(),
        db_path: String::new(),
        max_limit: 500,
        max_subscriptions: 50,
        private_events,
    }
}

async fn open_store(tmp: &TempDir, keys: &Keys, port: u16) -> (Arc<RelayDatabase>, Arc<Groups>) {
    let database = Arc::new(
        RelayDatabase::new(tmp.path().join("db").to_string_lossy().to_string())
            .await
            .unwrap(),
    );
    let groups = Arc::new(
        Groups::load_groups(
            database.clone(),
            keys.public_key(),
            format!("ws://localhost:{port}"),
        )
        .await
        .unwrap(),
    );
    (database, groups)
}

struct Relay {
    _tmp: TempDir,
    url: String,
    database: Arc<RelayDatabase>,
}

async fn start_relay(trusted_readers: &[PublicKey], expiry_sweep_interval: Duration) -> Relay {
    let port = free_port();
    let tmp = TempDir::new().unwrap();
    let keys = Keys::generate();
    let (database, groups) = open_store(&tmp, &keys, port).await;
    let private_events = config::PrivateEventsSettings {
        trusted_readers: trusted_readers.iter().map(PublicKey::to_hex).collect(),
        expiry_sweep_interval,
    };
    tokio::spawn(server::run_server(
        settings(port, private_events),
        keys,
        Arc::clone(&database),
        groups,
    ));
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Relay {
                _tmp: tmp,
                url: format!("ws://localhost:{port}"),
                database,
            };
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("relay did not start");
}

// relay_builder allows one relay per process, so the scenarios share one.
#[tokio::test(flavor = "multi_thread")]
async fn private_events_over_a_real_relay() {
    bad_private_event_settings_stop_startup().await;
    let push = Keys::generate();
    let relay = start_relay(&[push.public_key()], Duration::from_secs(1)).await;
    gift_wraps_reach_only_their_recipient(&relay.url).await;
    dms_reach_only_their_author_and_recipient(&relay.url).await;
    public_events_still_reach_everyone(&relay.url).await;
    trusted_readers_see_every_private_event(&relay.url, &push).await;
    gift_wraps_need_exactly_one_recipient(&relay.url).await;
    expired_private_events_are_refused(&relay.url).await;
    expired_private_events_are_deleted(&relay).await;
    negentropy_is_refused(&relay.url).await;
}

/// Checked before the relay starts anything, so it never serves with them.
async fn bad_private_event_settings_stop_startup() {
    let (tmp, keys, port) = (TempDir::new().unwrap(), Keys::generate(), free_port());
    let (database, groups) = open_store(&tmp, &keys, port).await;
    let zero_interval = config::PrivateEventsSettings {
        expiry_sweep_interval: Duration::ZERO,
        ..Default::default()
    };
    let typo = config::PrivateEventsSettings {
        trusted_readers: vec!["npub1typo".to_string()],
        ..Default::default()
    };
    for (private_events, problem) in [
        (zero_interval, "expiry_sweep_interval"),
        (typo, "npub1typo"),
    ] {
        // A relay that starts anyway would serve forever instead of failing.
        let started = tokio::time::timeout(
            Duration::from_secs(5),
            server::run_server(
                settings(port, private_events),
                keys.clone(),
                Arc::clone(&database),
                Arc::clone(&groups),
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("relay started despite {problem:?}"));
        let err = format!("{:#}", started.unwrap_err());
        assert!(err.contains(problem), "{err}");
    }
}

async fn gift_wraps_reach_only_their_recipient(url: &str) {
    let (alice, eve) = (Keys::generate(), Keys::generate());
    let to_alice = Filter::new()
        .kind(Kind::GiftWrap)
        .pubkey(alice.public_key());

    let mut sender = Conn::open(url).await;
    let first = gift_wrap(&alice.public_key());
    assert!(sender.publish(&first).await.0);

    // Asking for private kinds without logging in triggers nostr-tools' AUTH.
    let mut eve_conn = Conn::open(url).await;
    let (ids, closed) = eve_conn.req("ask", to_alice.clone()).await;
    assert!(ids.is_empty());
    assert!(closed.unwrap().starts_with("auth-required:"));

    // Kindless requests need no login, but return private events only to
    // their recipient.
    let any_to_alice = Filter::new().pubkey(alice.public_key());
    assert_eq!(
        eve_conn.req("any", any_to_alice.clone()).await,
        (vec![], None)
    );

    // Logged in as someone else: still nothing.
    eve_conn.auth(&eve, url).await;
    assert_eq!(eve_conn.req("eve", to_alice.clone()).await, (vec![], None));

    let mut alice_conn = Conn::open(url).await;
    alice_conn.auth(&alice, url).await;
    assert_eq!(
        alice_conn.req("alice", to_alice.clone()).await,
        (vec![first.id], None)
    );
    // Her own connection, so `alice_conn` keeps a single live subscription.
    let mut alice_any = Conn::open(url).await;
    alice_any.auth(&alice, url).await;
    assert_eq!(
        alice_any.req("any", any_to_alice).await,
        (vec![first.id], None)
    );

    // Live delivery follows the same rule; both subscriptions stay open.
    let second = gift_wrap(&alice.public_key());
    assert!(sender.publish(&second).await.0);
    match alice_conn.recv().await {
        RelayMessage::Event { event, .. } => assert_eq!(event.id, second.id),
        other => panic!("unexpected {other:?}"),
    }
    assert!(eve_conn
        .next_within(Duration::from_millis(500))
        .await
        .is_none());
}

async fn dms_reach_only_their_author_and_recipient(url: &str) {
    let (bob, carol, eve) = (Keys::generate(), Keys::generate(), Keys::generate());
    let dm = private_event(Kind::EncryptedDirectMessage, &bob, &[carol.public_key()]);
    assert!(Conn::open(url).await.publish(&dm).await.0);

    // The filters web chat uses: sent DMs by author, received DMs by `p` tag.
    let sent = Filter::new()
        .kind(Kind::EncryptedDirectMessage)
        .author(bob.public_key());
    let received = Filter::new()
        .kind(Kind::EncryptedDirectMessage)
        .pubkey(carol.public_key());

    let mut anonymous = Conn::open(url).await;
    let (ids, closed) = anonymous.req("anon", sent.clone()).await;
    assert!(ids.is_empty());
    assert!(closed.unwrap().starts_with("auth-required:"));

    for (keys, filter) in [(&bob, &sent), (&carol, &received)] {
        let mut conn = Conn::open(url).await;
        conn.auth(keys, url).await;
        assert_eq!(conn.req("dm", filter.clone()).await, (vec![dm.id], None));
    }
    let mut eve_conn = Conn::open(url).await;
    eve_conn.auth(&eve, url).await;
    for filter in [sent, received] {
        assert_eq!(eve_conn.req("eve", filter).await, (vec![], None));
    }
}

/// Hiding private events hides nothing else: a note and a gift wrap to the
/// same person, asked for together, logged out and logged in.
async fn public_events_still_reach_everyone(url: &str) {
    let (carol, eve) = (Keys::generate(), Keys::generate());
    let note = EventBuilder::text_note("hi carol")
        .tag(Tag::public_key(carol.public_key()))
        .sign_with_keys(&Keys::generate())
        .unwrap();
    let wrap = gift_wrap(&carol.public_key());
    let mut sender = Conn::open(url).await;
    for event in [&note, &wrap] {
        assert!(sender.publish(event).await.0);
    }

    let to_carol = Filter::new().pubkey(carol.public_key());
    let mut anonymous = Conn::open(url).await;
    assert_eq!(anonymous.req("anon", to_carol).await, (vec![note.id], None));

    let note_or_wrap = Filter::new()
        .kinds([Kind::TextNote, Kind::GiftWrap])
        .pubkey(carol.public_key());
    let mut eve_conn = Conn::open(url).await;
    eve_conn.auth(&eve, url).await;
    assert_eq!(
        eve_conn.req("eve", note_or_wrap.clone()).await,
        (vec![note.id], None)
    );

    let mut carol_conn = Conn::open(url).await;
    carol_conn.auth(&carol, url).await;
    let (mut ids, closed) = carol_conn.req("carol", note_or_wrap).await;
    ids.sort();
    let mut both = vec![note.id, wrap.id];
    both.sort();
    assert_eq!((ids, closed), (both, None));
}

/// A push service subscribes to every private event, with no `#p`, and is
/// served only because it is a trusted reader.
async fn trusted_readers_see_every_private_event(url: &str, push: &Keys) {
    let (alice, bob, eve) = (Keys::generate(), Keys::generate(), Keys::generate());
    let wrap = gift_wrap(&alice.public_key());
    let dm = private_event(Kind::EncryptedDirectMessage, &bob, &[alice.public_key()]);
    let mut sender = Conn::open(url).await;
    for event in [&wrap, &dm] {
        assert!(sender.publish(event).await.0);
    }

    let everything = Filter::new()
        .kinds([
            Kind::Custom(3079),
            Kind::GiftWrap,
            Kind::EncryptedDirectMessage,
        ])
        .since(seconds_from_now(-2 * 24 * 3600));
    let mut push_conn = Conn::open(url).await;
    push_conn.auth(push, url).await;
    let (ids, closed) = push_conn.req("push", everything.clone()).await;
    assert_eq!(closed, None);
    assert!(ids.contains(&wrap.id) && ids.contains(&dm.id));

    let mut eve_conn = Conn::open(url).await;
    eve_conn.auth(&eve, url).await;
    assert_eq!(eve_conn.req("eve", everything).await, (vec![], None));

    let live = gift_wrap(&bob.public_key());
    assert!(sender.publish(&live).await.0);
    match push_conn.recv().await {
        RelayMessage::Event { event, .. } => assert_eq!(event.id, live.id),
        other => panic!("unexpected {other:?}"),
    }
    assert!(eve_conn
        .next_within(Duration::from_millis(500))
        .await
        .is_none());
}

async fn gift_wraps_need_exactly_one_recipient(url: &str) {
    let (a, b) = (Keys::generate().public_key(), Keys::generate().public_key());
    let mut conn = Conn::open(url).await;
    for recipients in [&[][..], &[a, b][..]] {
        let wrap = private_event(Kind::GiftWrap, &Keys::generate(), recipients);
        let (accepted, reason) = conn.publish(&wrap).await;
        assert!(!accepted, "gift wrap to {} recipients", recipients.len());
        assert!(reason.starts_with("restricted:"), "{reason}");
    }
    // Kind 4 writes are unchanged.
    let dm = private_event(Kind::EncryptedDirectMessage, &Keys::generate(), &[a, b]);
    assert!(conn.publish(&dm).await.0);
}

async fn expired_private_events_are_refused(url: &str) {
    let recipient = Keys::generate().public_key();
    let mut conn = Conn::open(url).await;
    for kind in [Kind::GiftWrap, Kind::EncryptedDirectMessage] {
        let expired = expiring_at(kind, &Keys::generate(), &[recipient], seconds_from_now(-60));
        let (accepted, reason) = conn.publish(&expired).await;
        assert!(!accepted, "expired kind {kind}");
        assert!(reason.starts_with("restricted:"), "{reason}");
    }
}

async fn is_stored(database: &RelayDatabase, id: EventId) -> bool {
    !database
        .query(vec![Filter::new().id(id)], &Scope::Default)
        .await
        .unwrap()
        .is_empty()
}

/// The sweeper, running every second here, deletes a private event once it
/// expires and keeps the others.
async fn expired_private_events_are_deleted(relay: &Relay) {
    let recipient = Keys::generate().public_key();
    let soon = expiring_at(
        Kind::GiftWrap,
        &Keys::generate(),
        &[recipient],
        seconds_from_now(3),
    );
    let lasting = gift_wrap(&recipient);
    let mut conn = Conn::open(&relay.url).await;
    for event in [&soon, &lasting] {
        assert!(conn.publish(event).await.0);
    }
    assert!(is_stored(&relay.database, soon.id).await);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while is_stored(&relay.database, soon.id).await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expired gift wrap still stored"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(is_stored(&relay.database, lasting.id).await);
}

async fn negentropy_is_refused(url: &str) {
    let mut conn = Conn::open(url).await;
    for filter in [
        Filter::new().kind(Kind::GiftWrap),
        Filter::new().kind(Kind::TextNote),
    ] {
        let message = conn.neg_open(filter).await;
        assert!(message.starts_with("blocked:"), "{message}");
    }
}
