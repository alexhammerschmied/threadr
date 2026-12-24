use std::cell::Cell;
use std::collections::BTreeSet;
use threadr_adapter_contract::identity::{self, Access, Change, ContactSource, People, Resolution};
use threadr_adapter_contract::{
    AccountRef, Adapter, AllowedConversations, AttachmentMetadata, Contact, ConversationKind,
    ConversationRef, Direction, Evidence, Failure, IdentityRef, MessageRef, Query, ReadReceipts,
    SearchLimits, SessionState, SourceCapabilities, SourceId, SourcePage, SourceQuery, Window,
};

struct Book {
    revoke_on_read: bool,
    account: AccountRef,
    label: &'static str,
    lookups: Cell<usize>,
    reads: Cell<usize>,
    files: Cell<usize>,
}

impl Book {
    fn new(source: &str, account: &str, label: &'static str) -> Self {
        Self {
            revoke_on_read: false,
            account: AccountRef {
                source: SourceId(source.into()),
                id: account.into(),
            },
            label,
            lookups: Cell::new(0),
            reads: Cell::new(0),
            files: Cell::new(0),
        }
    }

    fn id(&self, id: &str) -> IdentityRef {
        IdentityRef {
            account: self.account.clone(),
            id: id.into(),
        }
    }

    fn room(&self, id: &str) -> ConversationRef {
        ConversationRef {
            account: self.account.clone(),
            id: id.into(),
        }
    }

    fn query(&self) -> Query {
        Query {
            window: Window { start: 0, end: 10 },
            conversation: Some(self.room("direct")),
            include_groups: false,
            attachment_metadata: false,
            page_size: 5,
        }
    }

    fn item(&self, id: &str, label: &str) -> Contact {
        Contact {
            identity: self.id(id),
            label: label.into(),
        }
    }
}

impl ContactSource for Book {
    fn consent_current(&self, _: &IdentityRef) -> bool {
        !self.revoke_on_read || self.reads.get() == 0
    }

    fn contact(&self, identity: &IdentityRef) -> Option<Contact> {
        self.lookups.set(self.lookups.get() + 1);
        assert_eq!(identity.account, self.account);
        match identity.id.as_str() {
            "7" => Some(self.item("7", self.label)),
            "8" => Some(self.item("8", "Thomas")),
            "9" => Some(self.item("9", "Hidden")),
            "mismatch" => Some(self.item("9", "Thomas")),
            _ => None,
        }
    }
}

impl Adapter for Book {
    fn account(&self) -> &AccountRef {
        &self.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        SourceCapabilities {
            contacts: true,
            message_windows: Some(SearchLimits {
                max_window_seconds: 20,
                max_page_size: 10,
                earliest_timestamp: None,
            }),
            attachment_metadata: true,
            read_receipts: ReadReceipts::Silent,
            required_session_state: SessionState::None,
        }
    }

    fn search_contacts(&self, _: &str) -> Result<Vec<Contact>, Failure> {
        panic!("unscoped contact search")
    }

    fn read_messages(&self, request: &SourceQuery<'_>) -> SourcePage {
        self.reads.set(self.reads.get() + 1);
        let room = self.room("direct");
        let author = self.id("7");
        let allowed = AllowedConversations::Only(BTreeSet::from([room.clone()]));
        assert_eq!(request.allowed_conversations, &allowed);
        assert_eq!(request.authors, &BTreeSet::from([author.clone()]));
        assert_eq!(request.query.conversation.as_ref(), Some(&room));
        assert!(!request.query.include_groups);
        assert!(!request.query.attachment_metadata);
        assert!(request.continuation.is_none());
        SourcePage::Complete(vec![Evidence {
            message: MessageRef {
                conversation: room,
                thread: None,
                id: "sample".into(),
            },
            author,
            timestamp: 4,
            kind: ConversationKind::Direct,
            direction: Direction::Incoming,
            excerpt: "synthetic observation".into(),
            attachments: Vec::new(),
        }])
    }

    fn attachment_metadata(&self, _: &MessageRef) -> Result<Vec<AttachmentMetadata>, Failure> {
        self.files.set(self.files.get() + 1);
        Ok(Vec::new())
    }
}

fn owner<const N: usize>(sources: [&dyn ContactSource; N]) -> People<'_> {
    People::new("u", sources).unwrap()
}

fn full(books: &[&Book]) -> Access {
    let mut access = Access::default();
    for book in books {
        access.people_read.insert(book.account.clone());
        access.identities.insert(book.id("7"));
        access.people_write.insert(book.id("7"));
        access.messages_read.insert(book.account.clone());
        access.direct.insert(book.room("direct"), book.id("7"));
    }
    access
}

fn proposed(host: &People<'_>, op: Change, ids: &[IdentityRef]) -> identity::Proposal {
    host.agent("u", "bot").unwrap().propose(op, ids).unwrap()
}

fn approve(host: &mut People<'_>, op: Change, ids: &[IdentityRef]) {
    let proposal = proposed(host, op, ids);
    let result = host.confirm_change("u", "bot", proposal, op, ids);
    assert_eq!(result, Ok(()));
}

#[test]
fn provider_revocation_during_direct_read_withholds_evidence() {
    let mut chat = Book::new("chat", "a", "C");
    chat.revoke_on_read = true;
    let mut host = owner([&chat]);
    host.set_access("bot", full(&[&chat]));
    let chosen = host.confirm_selection("u", "bot", &[chat.id("7")]).unwrap();
    let agent = host.agent("u", "bot").unwrap();
    assert_eq!(agent.context(&chosen, &chat.query()), Err(Failure::Denied));
    assert_eq!(chat.reads.get(), 1);
}

#[test]
fn manual_link_without_address_book() {
    let chat = Book::new("chat", "a", "C");
    let mail = Book::new("mail", "b", "M");
    let mut host = owner([&chat, &mail]);
    host.set_access("bot", full(&[&chat, &mail]));
    let ids = [chat.id("7"), mail.id("7")];
    approve(&mut host, Change::Link, &ids);
    let chosen = host.confirm_selection("u", "bot", &ids).unwrap();
    assert!(matches!(
        host.agent("u", "bot").unwrap().resolve("M", Some(&chosen)),
        Resolution::Confirmed(items) if items.len() == 2
    ));
    assert_eq!(chat.reads.get() + mail.reads.get(), 0);
}

#[test]
fn scope_precedes_lookup_and_ambiguity_never_reads_messages() {
    let a = Book::new("s", "first", "Thomas");
    let b = Book::new("s", "second", "Thomas");
    let mut host = owner([&a, &b]);
    assert!(host.agent("u", "bot").is_err());
    host.set_access("bot", Access::default());
    let agent = host.agent("u", "bot").unwrap();
    assert!(agent.search("Thomas").is_empty());
    assert_eq!(agent.resolve("Hidden", None), Resolution::Unresolved);
    assert_eq!((a.lookups.get(), b.lookups.get()), (0, 0));

    let mut access = full(&[&a]);
    access.identities.insert(b.id("7"));
    host.set_access("bot", access.clone());
    let agent = host.agent("u", "bot").unwrap();
    let first = a.item("7", "Thomas");
    let singleton = Resolution::NeedsSelection(first.clone());
    assert_eq!(agent.resolve("Thomas", None), singleton);
    assert!(agent.search("Hidden").is_empty());
    assert_eq!((a.lookups.get(), b.lookups.get()), (2, 0));
    assert!(host.confirm_selection("u", "bot", &[b.id("7")]).is_err());
    assert!(host.confirm_selection("u", "bot", &[a.id("9")]).is_err());
    assert_eq!(b.lookups.get(), 0);

    access.identities.insert(a.id("8"));
    access.identities.insert(a.id("mismatch"));
    host.set_access("bot", access);
    let agent = host.agent("u", "bot").unwrap();
    let both = vec![first.clone(), a.item("8", "Thomas")];
    assert_eq!(agent.search("Thomas"), both);
    let ambiguous = Resolution::Ambiguous(both);
    assert_eq!(agent.resolve("Thomas", None), ambiguous);
    let unlinked = [a.id("7"), a.id("8")];
    assert!(host.confirm_selection("u", "bot", &unlinked).is_err());
    let other = host.confirm_selection("u", "bot", &[a.id("8")]).unwrap();
    assert_eq!(agent.context(&other, &a.query()), Err(Failure::Denied));
    assert_eq!((a.reads.get(), b.reads.get()), (0, 0));

    let chosen = host.confirm_selection("u", "bot", &[a.id("7")]).unwrap();
    let confirmed = Resolution::Confirmed(vec![first]);
    assert_eq!(agent.resolve("Thomas", Some(&chosen)), confirmed);
    assert_eq!(a.reads.get(), 0);
    let evidence = agent.context(&chosen, &a.query()).unwrap();
    assert_eq!(evidence[0].author, a.id("7"));
    assert_eq!((a.reads.get(), b.reads.get()), (1, 0));
    assert_eq!(b.lookups.get(), 0);
}

#[test]
fn exact_human_approval_and_current_write_are_both_required() {
    let a = Book::new("s", "a", "Thomas");
    let b = Book::new("s", "b", "Tom");
    let c = Book::new("t", "b", "T");
    let mut host = owner([&a, &b, &c]);
    let ids = [a.id("7"), b.id("7"), c.id("7")];
    let mut access = full(&[&a, &b, &c]);
    access.identities.insert(a.id("8"));
    access.people_write.insert(a.id("8"));
    let mut limited = access.clone();
    limited.people_write.remove(&c.id("7"));
    host.set_access("bot", limited.clone());
    let agent = host.agent("u", "bot").unwrap();
    assert!(agent.propose(Change::Link, &ids).is_err());
    host.set_access("bot", access.clone());
    host.set_access("peer", access.clone());
    let agent = host.agent("u", "bot").unwrap();
    let duplicates = [a.id("7"), a.id("7")];
    assert!(agent.propose(Change::Link, &duplicates).is_err());
    let altered = [a.id("8"), b.id("7"), c.id("7")];
    for approval in [&ids[..2], &altered, &duplicates] {
        let p = proposed(&host, Change::Link, &ids);
        let result = host.confirm_change("u", "bot", p, Change::Link, approval);
        assert_eq!(result, Err(Failure::Denied));
    }
    let p = proposed(&host, Change::Link, &ids);
    let result = host.confirm_change("u", "bot", p, Change::Unlink, &ids);
    assert_eq!(result, Err(Failure::Denied));
    let p = proposed(&host, Change::Link, &ids);
    let result = host.confirm_change("u", "peer", p, Change::Link, &ids);
    assert_eq!(result, Err(Failure::Denied));
    let p = proposed(&host, Change::Link, &ids);
    assert_eq!(p.requested().0, Change::Link);
    assert_eq!(p.requested().1.len(), 3);
    assert!(host.confirm_selection("u", "bot", &ids).is_err());
    host.set_access("bot", limited.clone());
    host.set_access("bot", access.clone());
    let result = host.confirm_change("u", "bot", p, Change::Link, &ids);
    assert_eq!(result, Err(Failure::Denied));
    approve(&mut host, Change::Link, &ids);
    let agent = host.agent("u", "bot").unwrap();
    assert!(agent.propose(Change::Unlink, &ids[..2]).is_err());
    let p = proposed(&host, Change::Unlink, &ids);
    let result = host.confirm_change("u", "bot", p, Change::Unlink, &altered);
    assert_eq!(result, Err(Failure::Denied));
    let p = proposed(&host, Change::Unlink, &ids);
    host.set_access("bot", limited);
    let result = host.confirm_change("u", "bot", p, Change::Unlink, &ids);
    assert_eq!(result, Err(Failure::Denied));
    let agent = host.agent("u", "bot").unwrap();
    assert!(agent.propose(Change::Unlink, &ids).is_err());
    assert!(host.confirm_selection("u", "bot", &ids).is_ok());
    host.set_access("bot", access);
    approve(&mut host, Change::Unlink, &ids);
    assert!(host.confirm_selection("u", "bot", &ids).is_err());
    assert_eq!(a.reads.get() + b.reads.get() + c.reads.get(), 0);
}

#[test]
fn aliases_are_local_and_hidden_links_do_not_change_visible_handles() {
    let a = Book::new("alpha", "same", "Thomas");
    let b = Book::new("beta", "same", "Tom");
    let ids = [a.id("7"), b.id("7")];
    let mut host = owner([&a, &b]);
    let access = full(&[&a, &b]);
    host.set_access("bot", access.clone());
    let mut peer = access.clone();
    peer.people_write.clear();
    peer.messages_read.remove(&b.account);
    host.set_access("peer", peer);
    let mut limited = full(&[&a]);
    limited.people_read.insert(b.account.clone());
    host.set_access("limited", limited);
    let single = host.confirm_selection("u", "limited", &ids[..1]).unwrap();
    approve(&mut host, Change::Link, &ids);
    let limited = host.agent("u", "limited").unwrap();
    let before = b.lookups.get();
    assert!(limited.search("Tom").is_empty());
    let expected = Resolution::NeedsSelection(a.item("7", "Thomas"));
    assert_eq!(limited.resolve("Thomas", None), expected);
    assert!(host.confirm_selection("u", "limited", &ids).is_err());
    assert!(limited.propose(Change::Unlink, &ids).is_err());
    assert_eq!(b.lookups.get(), before);
    assert!(limited.context(&single, &a.query()).is_ok());
    assert_eq!(limited.context(&single, &b.query()), Err(Failure::Denied));

    let linked = host.confirm_selection("u", "bot", &ids).unwrap();
    let agent = host.agent("u", "bot").unwrap();
    let contacts = vec![a.item("7", "Thomas"), b.item("7", "Tom")];
    let confirmed = Resolution::Confirmed(contacts);
    assert_eq!(agent.resolve("Thomas", Some(&linked)), confirmed);
    assert_eq!(agent.resolve("Tom", Some(&linked)), confirmed);
    let wrong = agent.resolve("Unrelated", Some(&linked));
    assert_eq!(wrong, Resolution::Unresolved);
    let peer = host.agent("u", "peer").unwrap();
    assert_eq!(peer.context(&linked, &a.query()), Err(Failure::Denied));
    let own = host.confirm_selection("u", "peer", &ids).unwrap();
    assert_eq!(peer.context(&own, &b.query()), Err(Failure::Denied));
    assert!(peer.context(&own, &a.query()).is_ok());
    assert_eq!((a.reads.get(), b.reads.get()), (2, 0));
    assert!(agent.context(&linked, &b.query()).is_ok());
    assert_eq!(b.reads.get(), 1);

    let mut other = owner([&a, &b]);
    other.set_access("bot", access.clone());
    assert!(other.confirm_selection("u", "bot", &ids).is_err());
    approve(&mut other, Change::Link, &ids);
    let foreign = other.agent("u", "bot").unwrap();
    assert_eq!(foreign.context(&linked, &a.query()), Err(Failure::Denied));
    let sources: [&dyn ContactSource; 2] = [&a, &b];
    let mut tenant = People::new("v", sources).unwrap();
    tenant.set_access("bot", access);
    assert!(host.agent("v", "bot").is_err());
    assert!(tenant.confirm_selection("v", "bot", &ids).is_err());
    let foreign = tenant.agent("v", "bot").unwrap();
    assert_eq!(foreign.context(&linked, &a.query()), Err(Failure::Denied));

    approve(&mut host, Change::Unlink, &ids);
    let agent = host.agent("u", "bot").unwrap();
    assert_eq!(agent.context(&linked, &a.query()), Err(Failure::Denied));
    assert!(host.confirm_selection("u", "bot", &ids).is_err());
    approve(&mut host, Change::Link, &ids);
    let agent = host.agent("u", "bot").unwrap();
    let stale = agent.resolve("Thomas", Some(&linked));
    assert_eq!(stale, Resolution::Unresolved);
    assert_eq!(agent.context(&linked, &b.query()), Err(Failure::Denied));
    let peer = host.agent("u", "peer").unwrap();
    assert_eq!(peer.context(&own, &a.query()), Err(Failure::Denied));
    assert_eq!((a.reads.get(), b.reads.get()), (2, 1));
    let fresh = host.confirm_selection("u", "bot", &ids).unwrap();
    assert!(agent.context(&fresh, &b.query()).is_ok());
    let limited = host.agent("u", "limited").unwrap();
    assert!(limited.context(&single, &a.query()).is_ok());
    assert_eq!((a.reads.get(), b.reads.get()), (3, 2));
}

#[test]
fn current_resource_checks_precede_content_and_restoration_needs_new_selection() {
    let a = Book::new("s", "a", "Thomas");
    let b = Book::new("s", "b", "Thomas");
    let mut host = owner([&a, &b]);
    let access = full(&[&a, &b]);
    host.set_access("bot", access.clone());
    let ids = [a.id("7")];
    let old = host.confirm_selection("u", "bot", &ids).unwrap();
    let agent = host.agent("u", "bot").unwrap();
    let mut query = a.query();
    query.attachment_metadata = true;
    assert_eq!(agent.context(&old, &query), Err(Failure::Denied));
    query.attachment_metadata = false;
    query.include_groups = true;
    assert_eq!(agent.context(&old, &query), Err(Failure::Denied));
    query.include_groups = false;
    query.conversation = None;
    assert_eq!(agent.context(&old, &query), Err(Failure::Denied));
    query.conversation = Some(a.room("elsewhere"));
    assert_eq!(agent.context(&old, &query), Err(Failure::Denied));
    assert_eq!(agent.context(&old, &b.query()), Err(Failure::Denied));
    query = a.query();
    query.page_size = 11;
    assert_eq!(agent.context(&old, &query), Err(Failure::LimitExceeded));
    query.page_size = 0;
    assert_eq!(agent.context(&old, &query), Err(Failure::InvalidRequest));

    let mut denied = access.clone();
    denied.people_read.remove(&a.account);
    host.set_access("bot", denied);
    assert!(host.confirm_selection("u", "bot", &ids).is_err());
    let agent = host.agent("u", "bot").unwrap();
    assert_eq!(agent.context(&old, &a.query()), Err(Failure::Denied));
    let mut denied = access.clone();
    denied.identities.remove(&a.id("7"));
    host.set_access("bot", denied);
    assert!(host.confirm_selection("u", "bot", &ids).is_err());

    let mut no_messages = access.clone();
    no_messages.messages_read.remove(&a.account);
    let mut no_room = access.clone();
    no_room.direct.remove(&a.room("direct"));
    let mut collision = access.clone();
    collision.direct.insert(a.room("direct"), b.id("7"));
    for denied in [no_messages, no_room, collision] {
        host.set_access("bot", denied);
        let fresh = host.confirm_selection("u", "bot", &ids).unwrap();
        let agent = host.agent("u", "bot").unwrap();
        assert_eq!(agent.context(&fresh, &a.query()), Err(Failure::Denied));
    }
    host.set_access("bot", access);
    let agent = host.agent("u", "bot").unwrap();
    assert_eq!(agent.context(&old, &a.query()), Err(Failure::Denied));
    assert_eq!((a.reads.get(), b.reads.get()), (0, 0));
    assert_eq!((a.files.get(), b.files.get()), (0, 0));
    let fresh = host.confirm_selection("u", "bot", &ids).unwrap();
    assert!(agent.context(&fresh, &a.query()).is_ok());
    assert_eq!((a.reads.get(), b.reads.get()), (1, 0));
    assert_eq!((a.files.get(), b.files.get()), (0, 0));
}
