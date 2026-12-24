use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::slice;
use threadr_adapter_contract::*;

const LIMITS: SearchLimits = SearchLimits {
    max_window_seconds: 100,
    max_page_size: 4,
    earliest_timestamp: Some(0),
};

#[derive(Debug, Eq, PartialEq)]
struct ObservedRead {
    authors: BTreeSet<IdentityRef>,
    query: Query,
    allowed_conversations: AllowedConversations,
    continuation: Option<String>,
}

struct Synthetic {
    account: AccountRef,
    caps: SourceCapabilities,
    contacts: RefCell<Vec<Contact>>,
    account_calls: Cell<usize>,
    cap_calls: Cell<usize>,
    contact_calls: Cell<usize>,
    file_calls: Cell<usize>,
    reads: RefCell<Vec<ObservedRead>>,
    pages: RefCell<VecDeque<SourcePage>>,
    files: RefCell<Vec<AttachmentMetadata>>,
}

impl Synthetic {
    fn new(source: &str, id: &str) -> Self {
        let account = AccountRef {
            source: SourceId(source.into()),
            id: id.into(),
        };
        let identity = IdentityRef {
            account: account.clone(),
            id: "person-1".into(),
        };
        let contacts = vec![Contact {
            identity,
            label: "Thomas".into(),
        }];
        Self {
            account,
            caps: SourceCapabilities {
                contacts: true,
                message_windows: Some(LIMITS),
                attachment_metadata: true,
                read_receipts: ReadReceipts::Silent,
                required_session_state: SessionState::None,
            },
            contacts: RefCell::new(contacts),
            account_calls: Cell::new(0),
            cap_calls: Cell::new(0),
            contact_calls: Cell::new(0),
            file_calls: Cell::new(0),
            reads: RefCell::new(Vec::new()),
            pages: RefCell::new(VecDeque::new()),
            files: RefCell::new(Vec::new()),
        }
    }

    fn callback_counts(&self) -> [usize; 5] {
        [
            self.account_calls.get(),
            self.cap_calls.get(),
            self.contact_calls.get(),
            self.reads.borrow().len(),
            self.file_calls.get(),
        ]
    }

    fn assert_callback_delta(&self, before: [usize; 5], delta: [usize; 5]) {
        let expected: [usize; 5] = std::array::from_fn(|i| before[i] + delta[i]);
        assert_eq!(
            self.callback_counts(),
            expected,
            "callbacks (account, capabilities, contacts, messages, metadata) for {:?}",
            self.account
        );
    }

    fn identity(&self) -> IdentityRef {
        self.contacts.borrow()[0].identity.clone()
    }

    fn conversation(&self, id: &str) -> ConversationRef {
        ConversationRef {
            account: self.account.clone(),
            id: id.into(),
        }
    }

    fn item(&self, id: &str, timestamp: i64) -> Evidence {
        self.item_in("space-1", id, timestamp)
    }

    fn item_in(&self, room: &str, id: &str, timestamp: i64) -> Evidence {
        let conversation = self.conversation(room);
        let thread = ThreadRef {
            conversation: conversation.clone(),
            id: "thread-1".into(),
        };
        Evidence {
            message: MessageRef {
                conversation,
                thread: Some(thread),
                id: id.into(),
            },
            author: self.identity(),
            timestamp,
            kind: ConversationKind::Direct,
            direction: Direction::Incoming,
            excerpt: "Synthetic excerpt".into(),
            attachments: Vec::new(),
        }
    }

    fn script(&self, pages: impl IntoIterator<Item = SourcePage>) {
        self.pages.borrow_mut().extend(pages);
    }
}

impl Adapter for Synthetic {
    fn account(&self) -> &AccountRef {
        self.account_calls.set(self.account_calls.get() + 1);
        &self.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        self.cap_calls.set(self.cap_calls.get() + 1);
        self.caps
    }

    fn search_contacts(&self, name: &str) -> Result<Vec<Contact>, Failure> {
        self.contact_calls.set(self.contact_calls.get() + 1);
        let contacts = self.contacts.borrow();
        let found = contacts
            .iter()
            .filter(|item| item.label == name)
            .cloned()
            .collect();
        Ok(found)
    }

    fn read_messages(&self, request: &SourceQuery<'_>) -> SourcePage {
        self.reads.borrow_mut().push(ObservedRead {
            authors: request.authors.clone(),
            query: request.query.clone(),
            allowed_conversations: request.allowed_conversations.clone(),
            continuation: request.continuation.map(str::to_owned),
        });
        self.pages
            .borrow_mut()
            .pop_front()
            .expect("unexpected adapter read")
    }

    fn attachment_metadata(
        &self,
        _parent: &MessageRef,
    ) -> Result<Vec<AttachmentMetadata>, Failure> {
        self.file_calls.set(self.file_calls.get() + 1);
        Ok(self.files.borrow().clone())
    }
}

struct SingleMessage {
    item: Evidence,
}

impl Adapter for SingleMessage {
    fn account(&self) -> &AccountRef {
        &self.item.author.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        SourceCapabilities {
            contacts: true,
            message_windows: Some(LIMITS),
            attachment_metadata: false,
            read_receipts: ReadReceipts::Silent,
            required_session_state: SessionState::None,
        }
    }

    fn search_contacts(&self, name: &str) -> Result<Vec<Contact>, Failure> {
        if name != "Thomas" {
            return Ok(Vec::new());
        }
        Ok(vec![Contact {
            identity: self.item.author.clone(),
            label: "Thomas".into(),
        }])
    }

    fn read_messages(&self, request: &SourceQuery<'_>) -> SourcePage {
        if request.continuation.is_some() {
            return SourcePage::Unavailable(Failure::Unsupported);
        }
        let item = &self.item;
        let conversation = &item.message.conversation;
        let granted = match request.allowed_conversations {
            AllowedConversations::All => true,
            AllowedConversations::Only(allowed) => allowed.contains(conversation),
        };
        let query = request.query;
        if granted
            && query
                .conversation
                .as_ref()
                .is_none_or(|id| id == conversation)
            && request.authors.contains(&item.author)
            && (query.window.start..query.window.end).contains(&item.timestamp)
        {
            SourcePage::Complete(vec![item.clone()])
        } else {
            SourcePage::Complete(Vec::new())
        }
    }
}

fn account_grants(principal: &str, sources: &[&Synthetic]) -> Grants {
    let mut grants = Grants::new(principal);
    for source in sources {
        grants.allow(
            source.account.clone(),
            [
                Scope::CapabilitiesRead,
                Scope::PeopleRead,
                Scope::MessagesRead,
            ],
        );
    }
    grants
}

fn grants(principal: &str, sources: &[&Synthetic]) -> Grants {
    let mut grants = account_grants(principal, sources);
    for source in sources {
        grants.allow_conversation(source.conversation("space-1"));
    }
    grants
}

fn query() -> Query {
    Query {
        window: Window { start: 10, end: 20 },
        conversation: None,
        include_groups: false,
        attachment_metadata: true,
        page_size: 4,
    }
}

fn select(connector: &Connector<'_>, grants: &Grants, ids: &[IdentityRef]) -> ResolvedPerson {
    let Resolution::Resolved(person) = connector.resolve(grants, "Thomas", ids) else {
        panic!("expected explicit selection to resolve");
    };
    person
}

fn attachment(parent: &MessageRef) -> AttachmentMetadata {
    AttachmentMetadata {
        reference: AttachmentRef {
            message: parent.clone(),
            id: "file-1".into(),
        },
        filename: "synthetic.pdf".into(),
        media_type: Some("application/pdf".into()),
        size_bytes: Some(120),
    }
}

fn coverage<'a>(result: &'a ContextResult, source: &Synthetic) -> &'a Coverage {
    &result.sources[&source.account].coverage
}

#[test]
fn connector_reads_from_distinct_adapter_implementations() {
    let chat = Synthetic::new("chat", "account-1");
    let account = AccountRef {
        source: SourceId("single-message".into()),
        id: "account-1".into(),
    };
    let author = IdentityRef {
        account: account.clone(),
        id: "person-1".into(),
    };
    let conversation = ConversationRef {
        account: account.clone(),
        id: "room-1".into(),
    };
    let item = Evidence {
        message: MessageRef {
            conversation: conversation.clone(),
            thread: None,
            id: "message-1".into(),
        },
        author: author.clone(),
        timestamp: 12,
        kind: ConversationKind::Direct,
        direction: Direction::Incoming,
        excerpt: "Single synthetic message".into(),
        attachments: Vec::new(),
    };
    let single = SingleMessage { item: item.clone() };
    let mut connector = Connector::new([&chat as &dyn Adapter, &single]).unwrap();
    let mut trusted = grants("agent", &[&chat]);
    trusted.allow(account.clone(), [Scope::PeopleRead, Scope::MessagesRead]);
    trusted.allow_conversation(conversation);
    let trusted = connector.set_grants(&trusted);
    let person = select(&connector, &trusted, &[chat.identity(), author]);
    let scripted = chat.item("message-1", 15);
    chat.script([SourcePage::Complete(vec![scripted.clone()])]);

    let result = connector
        .context(&trusted, &person, &query(), None)
        .unwrap();
    assert_eq!(result.evidence, vec![item, scripted]);
    assert_eq!(result.sources.len(), 2);
    assert!(matches!(
        &result.sources[&account].coverage,
        Coverage::Complete
    ));
    assert!(matches!(coverage(&result, &chat), Coverage::Complete));
}

#[test]
fn matching_names_do_not_authorize_content_reads() {
    let chat = Synthetic::new("chat", "account-1");
    let other = Synthetic::new("chat", "account-2");
    let mut connector = Connector::new([&chat as &dyn Adapter, &other]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&chat, &other]));
    let Resolution::Ambiguous(candidates) = connector.resolve(&grants, "Thomas", &[]) else {
        panic!("two stable IDs with the same label must be ambiguous");
    };
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].label, candidates[1].label);
    assert_eq!(candidates[0].identity.id, candidates[1].identity.id);
    assert_ne!(candidates[0].identity, candidates[1].identity);

    let mut forged = chat.identity();
    forged.id = "Thomas".into();
    assert!(matches!(
        connector.resolve(&grants, "Thomas", &[forged]),
        Resolution::Unresolved
    ));
    assert!(chat.reads.borrow().is_empty());
    assert!(other.reads.borrow().is_empty());

    let chosen = other.identity();
    let person = select(&connector, &grants, slice::from_ref(&chosen));
    assert_eq!(person.identities(), &BTreeSet::from([chosen.clone()]));
    let item = other.item("message-1", 10);
    other.script([SourcePage::Complete(vec![item.clone()])]);
    let response = connector.context(&grants, &person, &query(), None).unwrap();
    assert_eq!(response.evidence, vec![item]);
    assert_eq!(response.sources.len(), 1);
    assert!(matches!(coverage(&response, &other), Coverage::Complete));
    assert!(chat.reads.borrow().is_empty());
    assert_eq!(other.reads.borrow()[0].authors, BTreeSet::from([chosen]));
}

fn local_client(
    connector: &Connector<'_>,
    grants: &Grants,
    selection: &[IdentityRef],
) -> ContextResult {
    let person = select(connector, grants, selection);
    connector.context(grants, &person, &query(), None).unwrap()
}

// Test-only typed dispatch, not a transport or an MCP client.
enum ClientRequest {
    Resolve {
        name: String,
        selection: Vec<IdentityRef>,
    },
    Context {
        person: ResolvedPerson,
        query: Query,
    },
}

enum ClientResponse {
    Resolve(Resolution),
    Context(Result<ContextResult, RequestError>),
}

fn dispatch(connector: &Connector<'_>, grants: &Grants, request: ClientRequest) -> ClientResponse {
    match request {
        ClientRequest::Resolve { name, selection } => {
            ClientResponse::Resolve(connector.resolve(grants, &name, &selection))
        }
        ClientRequest::Context { person, query } => {
            ClientResponse::Context(connector.context(grants, &person, &query, None))
        }
    }
}

#[test]
fn synthetic_frontends_get_identical_sorted_source_evidence() {
    let chat = Synthetic::new("chat", "account-1");
    let mail = Synthetic::new("mail", "account-1");
    let hidden = Synthetic::new("chat", "hidden");
    let mut connector = Connector::new([&mail as &dyn Adapter, &hidden, &chat]).unwrap();
    let local_grants = connector.set_grants(&grants("agent", &[&chat, &mail]));
    let dispatch_grants = local_grants.clone();
    let selection = [chat.identity(), mail.identity()];
    let c = chat.item("message-1", 15);
    let mut m = mail.item("message-1", 15);
    let early = mail.item("message-2", 12);
    let gap = Window { start: 16, end: 20 };
    m.attachments.push(attachment(&m.message));
    for _ in 0..2 {
        chat.script([SourcePage::Complete(vec![c.clone(), c.clone()])]);
        mail.script([SourcePage::Partial {
            reason: PartialReason::Budget,
            evidence: vec![m.clone(), early.clone()],
            missing: vec![gap],
            continuation: None,
        }]);
    }
    let assert_calls = |runs| {
        for (source, runs) in [(&chat, runs), (&mail, runs), (&hidden, 0)] {
            assert_eq!(source.account_calls.get(), 1); // Registration only.
            assert_eq!(source.cap_calls.get(), 2 * runs);
            assert_eq!(source.contact_calls.get(), runs);
            assert_eq!(source.reads.borrow().len(), runs);
            assert_eq!(source.file_calls.get(), 0);
        }
    };

    let local = local_client(&connector, &local_grants, &selection);
    assert_calls(1);
    let ClientResponse::Resolve(Resolution::Resolved(person)) = dispatch(
        &connector,
        &dispatch_grants,
        ClientRequest::Resolve {
            name: "Thomas".into(),
            selection: selection.to_vec(),
        },
    ) else {
        panic!("expected a resolved person from dispatch");
    };
    let ClientResponse::Context(result) = dispatch(
        &connector,
        &dispatch_grants,
        ClientRequest::Context {
            person,
            query: query(),
        },
    ) else {
        panic!("expected a context response from dispatch");
    };
    let dispatched = result.unwrap();
    assert_calls(2);

    assert_eq!(local.evidence, vec![early, c, m]);
    assert_eq!(local.evidence, dispatched.evidence);
    for result in [&local, &dispatched] {
        assert_eq!(result.sources.len(), 2);
        assert!(matches!(coverage(result, &chat), Coverage::Complete));
        let Coverage::Partial {
            reason,
            missing,
            continuation: None,
        } = coverage(result, &mail)
        else {
            panic!("expected partial mail coverage without a continuation");
        };
        assert_eq!(*reason, PartialReason::Budget);
        assert_eq!(missing.as_slice(), &[gap]);
        for source in [&chat, &mail] {
            assert_eq!(
                result.sources[&source.account].inline_metadata,
                InlineMetadata::Requested
            );
        }
    }
    for source in [&chat, &mail] {
        let reads = source.reads.borrow();
        assert_eq!(reads[0], reads[1]);
    }
}

#[test]
fn discovery_omits_denied_accounts_and_rejects_writes_and_streams() {
    let visible = Synthetic::new("chat", "account-1");
    let hidden = Synthetic::new("chat", "account-2");
    let mut connector = Connector::new([&visible as &dyn Adapter, &hidden]).unwrap();
    let mut grants = Grants::new("agent");
    grants.allow(visible.account.clone(), [Scope::CapabilitiesRead]);
    assert!(connector.capabilities(&grants).is_empty());
    assert_eq!(visible.cap_calls.get(), 0);
    grants = connector.set_grants(&grants);
    for name in [
        "something.unknown",
        "people.link",
        "people.unlink",
        "messages.reply",
        "messages.send",
        "attachments.upload",
        "attachments.download",
    ] {
        assert_eq!(
            connector.operation(&grants, &visible.account, name),
            Availability::Unsupported
        );
    }
    assert_eq!(visible.cap_calls.get(), 0);
    assert_eq!(
        connector.operation(&grants, &hidden.account, "context.get"),
        Availability::Denied
    );
    let catalog = connector.capabilities(&grants);
    assert_eq!(catalog.len(), 1);
    let report = &catalog[&visible.account];
    assert_eq!(report.operations["context.get"], Availability::Denied);
    assert_eq!(report.search_limits, None);
    assert_eq!(report.read_receipts, None);
    assert_eq!(hidden.cap_calls.get(), 0);

    grants.allow(visible.account.clone(), [Scope::PeopleRead]);
    grants = connector.set_grants(&grants);
    let person = select(&connector, &grants, &[visible.identity()]);
    assert_eq!(
        connector
            .context(&grants, &person, &query(), None)
            .unwrap_err(),
        RequestError::Denied
    );
    assert!(visible.reads.borrow().is_empty());
    grants.allow(visible.account.clone(), [Scope::MessagesRead]);
    grants = connector.set_grants(&grants);
    let catalog = connector.capabilities(&grants);
    let report = &catalog[&visible.account];
    assert_eq!(report.operations["context.get"], Availability::Denied);
    assert_eq!(
        report.operations["attachments.search"],
        Availability::Denied
    );
    assert_eq!(report.search_limits, None);

    grants.allow_conversation(visible.conversation("space-1"));
    grants = connector.set_grants(&grants);
    let catalog = connector.capabilities(&grants);
    let report = &catalog[&visible.account];
    assert_eq!(report.operations["context.get"], Availability::Supported);
    assert_eq!(
        report.operations["attachments.search"],
        Availability::Supported
    );
    assert_eq!(
        report.operations["messages.reply"],
        Availability::Unsupported
    );
    assert_eq!(report.search_limits, Some(LIMITS));
    assert_eq!(report.read_receipts, Some(ReadReceipts::Silent));
    assert_eq!(report.required_session_state, SessionState::None);
}

#[test]
fn account_scopes_do_not_implicitly_grant_conversations() {
    let chat = Synthetic::new("chat", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let mut grants = connector.set_grants(&account_grants("agent", &[&chat]));
    let person = select(&connector, &grants, &[chat.identity()]);
    let item = chat.item_in("other-space", "message-1", 10);
    let explicit = Query {
        conversation: Some(item.message.conversation.clone()),
        ..query()
    };
    let before = chat.callback_counts();
    for request in [query(), explicit] {
        assert_eq!(
            connector
                .context(&grants, &person, &request, None)
                .unwrap_err(),
            RequestError::Denied
        );
        chat.assert_callback_delta(before, [0; 5]);
    }
    assert_eq!(
        connector.attachment_metadata(&grants, &item.message),
        Err(Failure::Denied)
    );
    chat.assert_callback_delta(before, [0; 5]);

    grants.allow_all_conversations(chat.account.clone());
    grants = connector.set_grants(&grants);
    chat.script([SourcePage::Complete(vec![item.clone()])]);
    let result = connector.context(&grants, &person, &query(), None).unwrap();
    assert_eq!(result.evidence, vec![item]);
    assert_eq!(
        chat.reads.borrow()[0].allowed_conversations,
        AllowedConversations::All
    );
}

#[test]
fn source_wide_queries_are_confined_to_granted_conversations() {
    let chat = Synthetic::new("chat", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let mut grants = grants("agent", &[&chat]);
    let first = chat.item("message-1", 10);
    let second = chat.item_in("space-2", "message-1", 11);
    grants.allow_conversation(second.message.conversation.clone());
    let grants = connector.set_grants(&grants);
    let person = select(&connector, &grants, &[chat.identity()]);
    let outside = chat.item_in("other-space", "message-1", 12);
    let explicit = Query {
        conversation: Some(outside.message.conversation.clone()),
        ..query()
    };
    let before = chat.callback_counts();
    assert_eq!(
        connector
            .context(&grants, &person, &explicit, None)
            .unwrap_err(),
        RequestError::Denied
    );
    chat.assert_callback_delta(before, [0; 5]);

    let allowed = AllowedConversations::Only(BTreeSet::from([
        first.message.conversation.clone(),
        second.message.conversation.clone(),
    ]));
    chat.script([
        SourcePage::Complete(vec![second.clone(), first.clone()]),
        SourcePage::Complete(vec![first.clone(), outside]),
    ]);
    let broad = query();
    let result = connector.context(&grants, &person, &broad, None).unwrap();
    assert_eq!(result.evidence, vec![first, second]);
    assert!(matches!(coverage(&result, &chat), Coverage::Complete));
    let rejected = connector.context(&grants, &person, &broad, None).unwrap();
    assert!(rejected.evidence.is_empty());
    assert!(matches!(
        coverage(&rejected, &chat),
        Coverage::Unavailable(Failure::InvalidProvenance)
    ));
    let reads = chat.reads.borrow();
    assert_eq!(reads.len(), 2);
    assert!(
        reads
            .iter()
            .all(|read| read.query == broad && read.allowed_conversations == allowed)
    );
}

#[test]
fn fresh_reads_never_fall_back_to_an_earlier_observation() {
    let chat = Synthetic::new("chat", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&chat]));
    let person = select(&connector, &grants, &[chat.identity()]);
    let before = chat.item("message-1", 11);
    let mut after = before.clone();
    after.excerpt = "Changed at the source".into();
    chat.script([
        SourcePage::Complete(vec![before.clone()]),
        SourcePage::Unavailable(Failure::Offline),
        SourcePage::Unavailable(Failure::Timeout),
        SourcePage::Complete(Vec::new()),
        SourcePage::Complete(vec![after.clone()]),
    ]);
    let query = query();
    let read = || connector.context(&grants, &person, &query, None).unwrap();
    assert_eq!(read().evidence, vec![before]);
    for failure in [Failure::Offline, Failure::Timeout] {
        let result = read();
        assert!(result.evidence.is_empty());
        assert!(matches!(
            coverage(&result, &chat),
            Coverage::Unavailable(actual) if *actual == failure
        ));
    }
    let empty = read();
    assert!(empty.evidence.is_empty());
    assert!(matches!(coverage(&empty, &chat), Coverage::Complete));
    assert_eq!(read().evidence, vec![after]);
    let reads = chat.reads.borrow();
    assert_eq!(reads.len(), 5);
    assert!(reads.iter().all(|call| call == &reads[0]));
}

#[test]
fn continuation_is_bound_to_principal_query_author_source_and_conversation_grant() {
    let chat = Synthetic::new("chat", "account-1");
    let mail = Synthetic::new("mail", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter, &mail]).unwrap();
    let agent = connector.set_grants(&grants("agent", &[&chat, &mail]));
    let other = connector.set_grants(&grants("other", &[&chat, &mail]));
    let ids = [chat.identity(), mail.identity()];
    let person = select(&connector, &agent, &ids);
    let other_person = select(&connector, &other, &ids);
    let query = query();
    let missing_range = Window { start: 15, end: 20 };
    let first_item = chat.item("message-1", 12);
    let next_item = chat.item("message-2", 17);
    let mail_item = mail.item("message-1", 13);
    mail.script([SourcePage::Complete(vec![mail_item.clone()])]);
    chat.script([
        SourcePage::Partial {
            reason: PartialReason::Budget,
            evidence: vec![first_item.clone()],
            missing: vec![missing_range],
            continuation: Some("source-cursor".into()),
        },
        SourcePage::Complete(vec![next_item.clone()]),
    ]);
    let first = connector.context(&agent, &person, &query, None).unwrap();
    assert_eq!(first.evidence, vec![first_item, mail_item]);
    assert!(matches!(coverage(&first, &mail), Coverage::Complete));
    let Coverage::Partial {
        reason,
        missing,
        continuation: Some(cursor),
    } = coverage(&first, &chat)
    else {
        panic!("expected partial coverage with continuation");
    };
    assert_eq!(*reason, PartialReason::Budget);
    assert_eq!(missing.as_slice(), &[missing_range]);
    assert_eq!(format!("{cursor:?}"), "Continuation(..)");
    let changed = Query {
        include_groups: true,
        ..query.clone()
    };
    let mail_only = select(&connector, &agent, &[mail.identity()]);
    let chat_before = chat.callback_counts();
    let mail_before = mail.callback_counts();
    for (grants, person, query) in [
        (&other, &other_person, &query),
        (&agent, &person, &changed),
        (&agent, &mail_only, &query),
    ] {
        let rejected = connector.context(grants, person, query, Some(cursor));
        assert_eq!(rejected.unwrap_err(), RequestError::InvalidContinuation);
        chat.assert_callback_delta(chat_before, [0; 5]);
        mail.assert_callback_delta(mail_before, [0; 5]);
    }

    // Updating mail changes the snapshot without revoking mail reads or changing chat's generation.
    let mut proposal = agent.clone();
    proposal.allow_conversation(mail.conversation("space-2"));
    let current = connector.set_grants(&proposal);
    let fresh_chat = chat.item("message-3", 14);
    let fresh_mail = mail.item_in("space-2", "message-2", 15);
    chat.script([SourcePage::Complete(vec![fresh_chat.clone()])]);
    mail.script([SourcePage::Complete(vec![fresh_mail.clone()])]);

    let chat_before = chat.callback_counts();
    let mail_before = mail.callback_counts();
    let resumed = connector
        .context(&current, &person, &query, Some(cursor))
        .unwrap();
    chat.assert_callback_delta(chat_before, [0, 1, 0, 1, 0]);
    mail.assert_callback_delta(mail_before, [0; 5]);
    assert_eq!(resumed.evidence, vec![next_item]);
    assert_eq!(resumed.sources.len(), 1);
    assert!(matches!(coverage(&resumed, &chat), Coverage::Complete));
    {
        let reads = chat.reads.borrow();
        assert_eq!(reads.len(), 2);
        assert_eq!(reads[1].continuation.as_deref(), Some("source-cursor"));
        assert_eq!(reads[1].authors, BTreeSet::from([chat.identity()]));
        assert_eq!(
            reads[1].allowed_conversations,
            reads[0].allowed_conversations
        );
    }

    // A fresh read with the same snapshot still fans out to both accounts.
    let chat_before = chat.callback_counts();
    let mail_before = mail.callback_counts();
    let fresh = connector.context(&current, &person, &query, None).unwrap();
    assert_eq!(fresh.evidence, vec![fresh_chat, fresh_mail]);
    assert_eq!(fresh.sources.len(), 2);
    chat.assert_callback_delta(chat_before, [0, 1, 0, 1, 0]);
    mail.assert_callback_delta(mail_before, [0, 1, 0, 1, 0]);
}

#[test]
fn context_does_not_read_from_an_adapter_that_may_mark_messages_read() {
    let mut mail = Synthetic::new("mail", "account-1");
    mail.caps.read_receipts = ReadReceipts::MayMarkRead;
    let mut connector = Connector::new([&mail as &dyn Adapter]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&mail]));
    let person = select(&connector, &grants, &[mail.identity()]);
    let before = mail.callback_counts();
    let result = connector.context(&grants, &person, &query(), None).unwrap();
    assert!(result.evidence.is_empty());
    assert!(matches!(
        coverage(&result, &mail),
        Coverage::Unavailable(Failure::Unsupported)
    ));
    mail.assert_callback_delta(before, [0, 1, 0, 0, 0]);
}

#[test]
fn changing_conversation_grants_invalidates_cursors_even_after_restoration() {
    let chat = Synthetic::new("chat", "account-1");
    let mail = Synthetic::new("mail", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter, &mail]).unwrap();
    let mut proposal = grants("agent", &[&chat, &mail]);
    proposal.allow_conversation(chat.conversation("space-2"));
    let initial = connector.set_grants(&proposal);
    let person = select(&connector, &initial, &[chat.identity(), mail.identity()]);
    let request = Query {
        conversation: Some(chat.conversation("space-1")),
        ..query()
    };

    // Resume under the issuing snapshot; the stages below issue separate cursors.
    let first_item = chat.item("message-1", 12);
    let mut next_item = chat.item("message-2", 17);
    next_item.attachments.push(attachment(&next_item.message));
    chat.script([
        SourcePage::Partial {
            reason: PartialReason::Budget,
            evidence: vec![first_item.clone()],
            missing: Vec::new(),
            continuation: Some("resume-cursor".into()),
        },
        SourcePage::Complete(vec![next_item.clone()]),
    ]);
    let issued = connector
        .context(&initial, &person, &request, None)
        .unwrap();
    assert_eq!(issued.evidence, vec![first_item]);
    let Coverage::Partial {
        continuation: Some(cursor),
        ..
    } = coverage(&issued, &chat)
    else {
        panic!("expected a continuation");
    };
    let chat_before = chat.callback_counts();
    let mail_before = mail.callback_counts();
    let resumed = connector
        .context(&initial, &person, &request, Some(cursor))
        .unwrap();
    chat.assert_callback_delta(chat_before, [0, 1, 0, 1, 0]);
    mail.assert_callback_delta(mail_before, [0; 5]);
    assert_eq!(resumed.evidence, vec![next_item]);
    assert_eq!(resumed.sources.len(), 1);
    assert!(matches!(coverage(&resumed, &chat), Coverage::Complete));
    assert_eq!(
        chat.reads.borrow().last().unwrap(),
        &ObservedRead {
            authors: BTreeSet::from([chat.identity()]),
            query: request.clone(),
            allowed_conversations: AllowedConversations::Only(BTreeSet::from([
                chat.conversation("space-1"),
                chat.conversation("space-2"),
            ])),
            continuation: Some("resume-cursor".into()),
        }
    );

    let mut wider = initial.clone();
    wider.allow_conversation(chat.conversation("space-3"));
    let narrower = grants("agent", &[&chat, &mail]);

    // Every state still authorizes space-1 for the same query and author.
    let stages: [(Option<&Grants>, &str, &[&str]); 4] = [
        (None, "initial", &["space-1", "space-2"]),
        (Some(&wider), "widened", &["space-1", "space-2", "space-3"]),
        (Some(&narrower), "narrowed", &["space-1"]),
        (Some(&initial), "restored", &["space-1", "space-2"]),
    ];
    let mut cursors: Vec<Continuation> = Vec::new();
    for (proposal, stage, rooms) in stages {
        let current = match proposal {
            Some(proposal) => connector.set_grants(proposal),
            None => initial.clone(),
        };
        let before = chat.callback_counts();
        for cursor in &cursors {
            assert_eq!(
                connector
                    .context(&current, &person, &request, Some(cursor))
                    .unwrap_err(),
                RequestError::InvalidContinuation,
                "{stage}"
            );
            chat.assert_callback_delta(before, [0; 5]);
        }

        let item = chat.item(stage, 12);
        chat.script([SourcePage::Partial {
            reason: PartialReason::Budget,
            evidence: vec![item.clone()],
            missing: Vec::new(),
            continuation: Some(format!("{stage}-cursor")),
        }]);
        let fresh = connector
            .context(&current, &person, &request, None)
            .unwrap();
        chat.assert_callback_delta(before, [0, 1, 0, 1, 0]);
        assert_eq!(fresh.evidence, vec![item]);
        let Coverage::Partial {
            continuation: Some(cursor),
            ..
        } = coverage(&fresh, &chat)
        else {
            panic!("expected a fresh continuation at {stage}");
        };
        cursors.push(cursor.as_ref().clone());

        let reads = chat.reads.borrow();
        let observed = reads.last().unwrap();
        assert_eq!(observed.query, request);
        assert_eq!(observed.authors, BTreeSet::from([chat.identity()]));
        assert_eq!(observed.continuation, None);
        assert_eq!(
            observed.allowed_conversations,
            AllowedConversations::Only(rooms.iter().map(|room| chat.conversation(room)).collect())
        );
    }
}

#[test]
fn superseded_grants_never_reach_adapters_and_restoration_does_not_revive_cursors() {
    let chat = Synthetic::new("chat", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let mut proposal = grants("agent", &[&chat]);
    let trusted = connector.set_grants(&proposal);
    let person = select(&connector, &trusted, &[chat.identity()]);
    let request = Query {
        conversation: Some(chat.conversation("space-1")),
        ..query()
    };
    let item = chat.item("message-1", 12);
    chat.script([
        SourcePage::Partial {
            reason: PartialReason::Budget,
            evidence: Vec::new(),
            missing: Vec::new(),
            continuation: Some("source-cursor".into()),
        },
        SourcePage::Complete(vec![item.clone()]),
    ]);
    let issued = connector
        .context(&trusted, &person, &request, None)
        .unwrap();
    let Coverage::Partial {
        continuation: Some(cursor),
        ..
    } = coverage(&issued, &chat)
    else {
        panic!("expected a continuation");
    };
    let calls = || {
        [
            chat.account_calls.get(),
            chat.cap_calls.get(),
            chat.contact_calls.get(),
            chat.reads.borrow().len(),
            chat.file_calls.get(),
        ]
    };
    let before = calls();

    let assert_stale = |connector: &Connector<'_>, snapshot: &Grants| {
        assert_eq!(
            connector.operation(snapshot, &chat.account, "context.get"),
            Availability::Denied
        );
        assert!(connector.capabilities(snapshot).is_empty());
        let search = connector.search_people(snapshot, "Thomas");
        assert!(search.candidates.is_empty());
        assert!(search.coverage.is_empty());
        assert!(matches!(
            connector.resolve(snapshot, "Thomas", &[chat.identity()]),
            Resolution::Unresolved
        ));
        assert_eq!(
            connector.attachment_metadata(snapshot, &item.message),
            Err(Failure::Denied)
        );
        assert_eq!(
            connector
                .context(snapshot, &person, &request, None)
                .unwrap_err(),
            RequestError::Denied
        );
        assert_eq!(
            connector
                .context(snapshot, &person, &request, Some(cursor))
                .unwrap_err(),
            RequestError::InvalidContinuation
        );
        assert_eq!(calls(), before);
    };

    proposal.clear_conversations(&chat.account);
    let revoked = connector.set_grants(&proposal);
    assert_stale(&connector, &trusted);
    assert_eq!(
        connector
            .context(&revoked, &person, &request, Some(cursor))
            .unwrap_err(),
        RequestError::InvalidContinuation
    );
    assert_eq!(calls(), before);

    // Even using the original snapshot as a trusted proposal restores only
    // the grant values, not the snapshot identity or the cursor generation.
    let restored = connector.set_grants(&trusted);
    assert_stale(&connector, &trusted);
    assert_eq!(
        connector
            .context(&restored, &person, &request, Some(cursor))
            .unwrap_err(),
        RequestError::InvalidContinuation
    );
    assert_eq!(calls(), before);

    let fresh = connector
        .context(&restored, &person, &request, None)
        .unwrap();
    assert_eq!(fresh.evidence, vec![item]);
    assert!(matches!(coverage(&fresh, &chat), Coverage::Complete));
    let reads = chat.reads.borrow();
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[0], reads[1]);
}

#[test]
fn partial_coverage_preserves_the_reason_without_a_cursor() {
    let chat = Synthetic::new("chat", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&chat]));
    let person = select(&connector, &grants, &[chat.identity()]);
    let item = chat.item("message-1", 10);
    let gap = Window { start: 15, end: 20 };
    for reason in [
        PartialReason::Truncation,
        PartialReason::Timeout,
        PartialReason::ProviderLimitation,
    ] {
        chat.script([SourcePage::Partial {
            reason,
            evidence: vec![item.clone()],
            missing: vec![gap],
            continuation: None,
        }]);
        let result = connector.context(&grants, &person, &query(), None).unwrap();
        assert_eq!(result.evidence, vec![item.clone()]);
        let Coverage::Partial {
            reason: actual,
            missing,
            continuation: None,
        } = coverage(&result, &chat)
        else {
            panic!("expected partial coverage without continuation");
        };
        assert_eq!(*actual, reason);
        assert_eq!(missing.as_slice(), &[gap]);
    }
}

#[test]
fn malformed_pages_are_rejected_before_any_item_or_cursor_is_returned() {
    let chat = Synthetic::new("chat", "account-1");
    let other = Synthetic::new("chat", "account-2");
    let mut connector = Connector::new([&chat as &dyn Adapter, &other]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&chat]));
    let person = select(&connector, &grants, &[chat.identity()]);
    let good = chat.item("message-1", 12);
    let base = chat.item("message-2", 12);
    let mut faults = vec![other.item("message-2", 12)];
    let mut bad_author = base.clone();
    bad_author.author.id = "other-person".into();
    faults.push(bad_author);
    let mut bad_thread = base.clone();
    bad_thread.message.thread.as_mut().unwrap().conversation.id = "foreign".into();
    faults.push(bad_thread);
    let mut empty_id = base.clone();
    empty_id.message.id.clear();
    faults.push(empty_id);
    let mut bad_file = base.clone();
    bad_file.attachments.push(attachment(&good.message));
    faults.push(bad_file);
    let mut bad_time = base.clone();
    bad_time.timestamp = 20;
    faults.push(bad_time);
    let mut outgoing = base.clone();
    outgoing.direction = Direction::Outgoing;
    faults.push(outgoing);
    let mut group = base.clone();
    group.kind = ConversationKind::Group;
    faults.push(group);
    let mut wrong_conversation = base;
    wrong_conversation.message.conversation.id = "other-space".into();
    wrong_conversation.message.thread = None;
    faults.push(wrong_conversation);
    let query = Query {
        conversation: Some(good.message.conversation.clone()),
        ..query()
    };
    for item in faults {
        chat.script([SourcePage::Partial {
            reason: PartialReason::Truncation,
            evidence: vec![good.clone(), item],
            missing: Vec::new(),
            continuation: Some("not-returned".into()),
        }]);
        let result = connector.context(&grants, &person, &query, None).unwrap();
        assert!(result.evidence.is_empty());
        assert!(matches!(
            coverage(&result, &chat),
            Coverage::Unavailable(Failure::InvalidProvenance)
        ));
    }
    chat.script([SourcePage::Partial {
        reason: PartialReason::Truncation,
        evidence: vec![good],
        missing: vec![Window { start: 19, end: 21 }],
        continuation: Some("not-returned".into()),
    }]);
    let result = connector.context(&grants, &person, &query, None).unwrap();
    assert!(result.evidence.is_empty());
    assert!(matches!(
        coverage(&result, &chat),
        Coverage::Unavailable(Failure::InvalidProvenance)
    ));
    assert!(other.reads.borrow().is_empty());
}

#[test]
fn searchable_adapter_reports_matching_coverage() {
    let chat = Synthetic::new("chat", "account-1");
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let mut grants = Grants::new("agent");
    grants.allow(
        chat.account.clone(),
        [Scope::CapabilitiesRead, Scope::PeopleRead],
    );
    let grants = connector.set_grants(&grants);
    let catalog = connector.capabilities(&grants);
    for op in ["people.search", "people.resolve"] {
        assert_eq!(
            connector.operation(&grants, &chat.account, op),
            Availability::Supported
        );
        assert_eq!(
            catalog[&chat.account].operations[op],
            Availability::Supported
        );
    }
    let search = connector.search_people(&grants, "Thomas");
    assert_eq!(search.coverage[&chat.account], Ok(()));
    assert_eq!(search.candidates[0].identity, chat.identity());
}

#[test]
fn disabled_contact_search_never_dispatches_even_with_read_grants() {
    let mut chat = Synthetic::new("chat", "account-1");
    chat.caps.contacts = false;
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let mut grants = Grants::new("agent");
    grants.allow(
        chat.account.clone(),
        [Scope::CapabilitiesRead, Scope::PeopleRead],
    );
    let grants = connector.set_grants(&grants);
    let catalog = connector.capabilities(&grants);
    for op in ["people.search", "people.resolve"] {
        assert_eq!(
            connector.operation(&grants, &chat.account, op),
            Availability::Unsupported
        );
        assert_eq!(
            catalog[&chat.account].operations[op],
            Availability::Unsupported
        );
    }
    let search = connector.search_people(&grants, "Thomas");
    assert_eq!(chat.contact_calls.get(), 0);
    assert!(search.candidates.is_empty());
    assert_eq!(search.coverage[&chat.account], Err(Failure::Unsupported));
}

#[test]
fn bad_contact_provenance_cannot_be_resolved() {
    let chat = Synthetic::new("chat", "account-1");
    let hidden = Synthetic::new("chat", "account-2");
    chat.contacts.borrow_mut().push(Contact {
        identity: hidden.identity(),
        label: "Thomas".into(),
    });
    let mut connector = Connector::new([&chat as &dyn Adapter, &hidden]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&chat]));
    let search = connector.search_people(&grants, "Thomas");
    assert!(search.candidates.is_empty());
    assert_eq!(search.coverage.len(), 1);
    assert_eq!(
        search.coverage[&chat.account],
        Err(Failure::InvalidProvenance)
    );
    assert!(matches!(
        connector.resolve(&grants, "Thomas", &[hidden.identity()]),
        Resolution::Unresolved
    ));
    assert_eq!(hidden.contact_calls.get(), 0);
    assert!(chat.reads.borrow().is_empty());
}

#[test]
fn metadata_requires_a_permitted_exact_parent() {
    let chat = Synthetic::new("chat", "account-1");
    let other = Synthetic::new("chat", "account-2");
    let mut connector = Connector::new([&chat as &dyn Adapter, &other]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&chat]));
    let parent = chat.item("message-1", 10).message;
    let foreign = other.item("message-1", 10).message;
    let sibling = chat.item("message-2", 10).message;
    let ungranted = chat.item_in("other-space", "message-1", 10).message;
    let file = attachment(&parent);
    let chat_before = chat.callback_counts();
    let other_before = other.callback_counts();
    for denied in [&foreign, &ungranted] {
        assert_eq!(
            connector.attachment_metadata(&grants, denied),
            Err(Failure::Denied)
        );
        chat.assert_callback_delta(chat_before, [0; 5]);
        other.assert_callback_delta(other_before, [0; 5]);
    }
    for wrong_parent in [foreign, sibling] {
        *chat.files.borrow_mut() = vec![file.clone(), attachment(&wrong_parent)];
        assert_eq!(
            connector.attachment_metadata(&grants, &parent),
            Err(Failure::InvalidProvenance)
        );
    }
    *chat.files.borrow_mut() = vec![file.clone()];
    let metadata = connector.attachment_metadata(&grants, &parent).unwrap();
    assert_eq!(metadata, vec![file]);
    assert_eq!(chat.file_calls.get(), 3);
    assert!(chat.reads.borrow().is_empty());
}

#[test]
fn limits_and_unsupported_metadata_are_reported_without_silent_truncation() {
    let mut chat = Synthetic::new("chat", "account-1");
    chat.caps.attachment_metadata = false;
    chat.caps.required_session_state = SessionState::CredentialsAndProtocolState;
    let mut connector = Connector::new([&chat as &dyn Adapter]).unwrap();
    let grants = connector.set_grants(&grants("agent", &[&chat]));
    let person = select(&connector, &grants, &[chat.identity()]);
    let catalog = connector.capabilities(&grants);
    assert_eq!(
        catalog[&chat.account].required_session_state,
        SessionState::CredentialsAndProtocolState
    );
    let too_large = Query {
        window: Window { start: 0, end: 101 },
        ..query()
    };
    let result = connector.context(&grants, &person, &too_large, None);
    let result = result.unwrap();
    assert!(matches!(
        coverage(&result, &chat),
        Coverage::Unavailable(Failure::LimitExceeded)
    ));
    assert!(chat.reads.borrow().is_empty());

    let item = chat.item("message-1", 10);
    chat.script([SourcePage::Complete(vec![item.clone()])]);
    let result = connector.context(&grants, &person, &query(), None).unwrap();
    assert_eq!(result.evidence, vec![item.clone()]);
    assert!(matches!(coverage(&result, &chat), Coverage::Complete));
    assert_eq!(
        result.sources[&chat.account].inline_metadata,
        InlineMetadata::Unsupported
    );
    assert!(!chat.reads.borrow()[0].query.attachment_metadata);
    assert_eq!(
        connector.attachment_metadata(&grants, &item.message),
        Err(Failure::Unsupported)
    );
    assert_eq!(chat.file_calls.get(), 0);
}
