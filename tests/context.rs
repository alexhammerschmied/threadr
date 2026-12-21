use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Duration;
use threadr_adapter_contract::context::{
    Batch, Binding, Calendar, Channel, Gap, Live, Record, Request, Route, Scan, Session, Status,
    Term, Version, When,
};
use threadr_adapter_contract::grants::{Action, Authority, Rights, TrustedPrincipal};
use threadr_adapter_contract::identity::{Access, Change, ContactSource, People, Resolution};
use threadr_adapter_contract::{
    AccountRef, Adapter, AttachmentMetadata, AttachmentRef, Contact, ConversationKind,
    ConversationRef, Direction, Evidence, Failure, IdentityRef, MessageRef, PartialReason,
    ReadReceipts, RequestError, SearchLimits, SessionState, SourceCapabilities, SourceId,
    ThreadRef, Window,
};

struct Days;

impl Calendar for Days {
    fn midnight(&self, zone: &str, day: i32) -> Option<i64> {
        match (zone, day) {
            ("Synthetic/Zone", 0) => Some(0),
            ("Synthetic/Zone", 1) => Some(23 * 3600),
            ("Synthetic/Zone", 2) => Some(48 * 3600),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Case {
    Normal,
    Empty,
    Gap,
    Fail(Failure),
    BadParent,
    BadAudience,
    BadAuthor,
    BadThread,
    Conflict,
    WrongFilter,
}

struct Demo {
    binding: Binding,
    reads: AtomicUsize,
    revision: AtomicU64,
    receipts: ReadReceipts,
    barrier: Option<Arc<Barrier>>,
    case: Case,
    width: u32,
}

impl Demo {
    fn new(source: &str, channel: Channel) -> Self {
        let account = AccountRef {
            source: SourceId(source.into()),
            id: "account".into(),
        };
        let identity = |id: &str| IdentityRef {
            account: account.clone(),
            id: id.into(),
        };
        Self {
            binding: Binding {
                owner: identity("me"),
                peer: identity("peer"),
                conversation: ConversationRef {
                    account,
                    id: "room".into(),
                },
                channel,
            },
            reads: AtomicUsize::new(0),
            revision: AtomicU64::new(1),
            receipts: ReadReceipts::Silent,
            barrier: None,
            case: Case::Normal,
            width: 64,
        }
    }

    fn route(&self) -> Route<'_> {
        Route {
            binding: self.binding.clone(),
            source: self,
            metadata: true,
            budget: Duration::from_secs(20),
        }
    }

    fn count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn row(&self, id: &str, time: i64, outgoing: bool, metadata: bool) -> Record {
        let binding = &self.binding;
        let group = binding.channel == Channel::Group;
        let message = MessageRef {
            conversation: binding.conversation.clone(),
            thread: Some(ThreadRef {
                conversation: binding.conversation.clone(),
                id: "thread".into(),
            }),
            id: id.into(),
        };
        let (author, recipient, direction) = if outgoing {
            (&binding.owner, &binding.peer, Direction::Outgoing)
        } else {
            (&binding.peer, &binding.owner, Direction::Incoming)
        };
        let mut attachments = Vec::new();
        if metadata {
            attachments.push(AttachmentMetadata {
                reference: AttachmentRef {
                    message: message.clone(),
                    id: "file".into(),
                },
                filename: "Budget.PDF".into(),
                media_type: Some("application/pdf".into()),
                size_bytes: Some(12),
            });
        }
        Record {
            recipients: if group {
                Vec::new()
            } else {
                vec![recipient.clone()]
            },
            evidence: Evidence {
                message,
                author: author.clone(),
                timestamp: time,
                kind: if group {
                    ConversationKind::Group
                } else {
                    ConversationKind::Direct
                },
                direction,
                excerpt: "shared topic".into(),
                attachments,
            },
        }
    }
}

impl Adapter for Demo {
    fn account(&self) -> &AccountRef {
        &self.binding.conversation.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        SourceCapabilities {
            contacts: true,
            message_windows: Some(SearchLimits {
                max_window_seconds: 200_000,
                max_page_size: self.width,
                earliest_timestamp: None,
            }),
            attachment_metadata: true,
            read_receipts: self.receipts,
            required_session_state: SessionState::None,
        }
    }
}

impl ContactSource for Demo {
    fn contact(&self, id: &IdentityRef) -> Option<Contact> {
        (id == &self.binding.peer).then(|| Contact {
            identity: id.clone(),
            label: "Thomas".into(),
        })
    }
}

fn version(row: Record, number: u64) -> Version {
    Version {
        message: row.evidence.message.clone(),
        number,
        value: Some(row),
    }
}

impl Live for Demo {
    fn read_silent(&self, scan: &Scan<'_>) -> Result<Batch, Failure> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if let Some(barrier) = &self.barrier {
            barrier.wait();
        }
        if let Case::Fail(error) = self.case {
            return Err(error);
        }
        let revision = self.revision.load(Ordering::SeqCst);
        if matches!(self.case, Case::Empty) {
            return scan.project(revision, Vec::new());
        }
        let a = self.row("a", 10, false, scan.metadata);
        let mut old = a.clone();
        old.evidence.excerpt = "obsolete".into();
        let removed = self.row("removed", 5, false, scan.metadata);
        let mut history = vec![
            version(a.clone(), 2),
            version(old.clone(), 1),
            version(a.clone(), 2),
            Version {
                message: removed.evidence.message.clone(),
                number: 2,
                value: None,
            },
            version(removed, 1),
            version(self.row("b", 10, false, scan.metadata), 1),
            version(self.row("end", 23 * 3600, false, scan.metadata), 1),
            version(self.row("next", 48 * 3600, false, scan.metadata), 1),
        ];
        if self.binding.channel != Channel::Group {
            history.push(version(self.row("c", 11, true, scan.metadata), 1));
        }
        if revision > 1 {
            history.push(Version {
                message: a.evidence.message.clone(),
                number: 3,
                value: None,
            });
        }
        if matches!(self.case, Case::Conflict) {
            history.push(version(old, 2));
        }
        let mut batch = scan.project(revision, history)?;
        match self.case {
            Case::Gap => {
                batch.gap = Some(Gap {
                    reason: PartialReason::ProviderLimitation,
                    missing: vec![Window { start: 0, end: 5 }],
                });
            }
            Case::BadParent => {
                batch.rows[0].evidence.attachments[0].reference.message.id = "foreign".into();
            }
            Case::BadAudience => batch.rows[0].recipients.push(self.binding.peer.clone()),
            Case::BadAuthor => batch.rows[0].evidence.author = self.binding.owner.clone(),
            Case::BadThread => {
                let thread = batch.rows[0].evidence.message.thread.as_mut().unwrap();
                thread.conversation.id = "foreign".into();
            }
            Case::WrongFilter => batch.rows.push(a),
            _ => {}
        }
        Ok(batch)
    }
}

fn people<'a>(sources: &[&'a Demo]) -> People<'a> {
    let contacts = sources.iter().map(|&s| s as &dyn ContactSource);
    let mut people = People::new("user", contacts).unwrap();
    let mut access = Access::default();
    let mut ids = Vec::new();
    for source in sources {
        access.people_read.insert(source.account().clone());
        let id = source.binding.peer.clone();
        access.identities.insert(id.clone());
        access.people_write.insert(id.clone());
        ids.push(id);
    }
    people.set_access("other", access.clone());
    people.set_access("agent", access);
    if ids.len() > 1 {
        let proposal = people
            .agent("user", "agent")
            .unwrap()
            .propose(Change::Link, &ids)
            .unwrap();
        people
            .confirm_change("user", "agent", proposal, Change::Link, &ids)
            .unwrap();
    }
    people
}

fn authority(sources: &[&Demo]) -> Authority {
    let mut authority = Authority::default();
    let mut rights = Rights::default();
    for source in sources {
        assert!(rights.allow_conversation(Action::Read, source.binding.conversation.clone()));
    }
    let principal = TrustedPrincipal::from_authenticated_agent("agent").unwrap();
    authority.replace_rights(&principal, rights).unwrap();
    authority
}

fn request() -> Request {
    Request {
        name: "Thomas".into(),
        when: When::Range(Window { start: 0, end: 20 }),
        conversation: None,
        direction: None,
        sender: None,
        groups: false,
        metadata: false,
        limit: 16,
    }
}

fn selected(
    people: &People<'_>,
    sources: &[&Demo],
) -> threadr_adapter_contract::identity::PersonRef {
    let ids: Vec<_> = sources.iter().map(|s| s.binding.peer.clone()).collect();
    people.confirm_selection("user", "agent", &ids).unwrap()
}

fn session<'a>(
    people: &'a People<'a>,
    authority: &'a Authority,
    sources: &[&'a Demo],
) -> Session<'a> {
    let routes = sources.iter().map(|s| s.route()).collect();
    Session::new(people, authority, "user", "agent", &Days, routes).unwrap()
}

#[test]
fn concurrent_silent_fanout_only_for_authorized_routes() {
    let gate = Arc::new(Barrier::new(2));
    let mut chat = Demo::new("chat", Channel::Chat);
    let mut mail = Demo::new("mail", Channel::Mail);
    let hidden = Demo::new("hidden", Channel::Chat);
    let mut noisy = Demo::new("noisy", Channel::Chat);
    noisy.receipts = ReadReceipts::MayMarkRead;
    chat.barrier = Some(Arc::clone(&gate));
    mail.barrier = Some(gate);
    let all = [&chat, &mail, &hidden, &noisy];
    let people = people(&all);
    let rights = authority(&[&chat, &mail, &noisy]);
    let person = selected(&people, &all);
    let session = session(&people, &rights, &all);
    let page = session.timeline(Some(&person), &request(), None).unwrap();
    assert_eq!(page.coverage.len(), 3);
    assert!(!page.coverage.contains_key(&hidden.binding.conversation));
    assert_eq!(
        page.coverage[&noisy.binding.conversation].status,
        Status::Unavailable(Failure::Unsupported)
    );
    assert_eq!(page.evidence.len(), 6);
    assert_eq!(page.evidence[0].message.id, "a");
    assert_eq!(
        page.evidence[0].message.conversation,
        chat.binding.conversation
    );
    assert_eq!(
        page.evidence[2].message.conversation,
        mail.binding.conversation
    );
    assert!(page.evidence.iter().all(|e| e.excerpt == "shared topic"));
    assert_eq!(
        (chat.count(), mail.count(), hidden.count(), noisy.count()),
        (1, 1, 0, 0)
    );
}

#[test]
fn selections_principals_resources_and_revocation_fail_before_content() {
    let chat = Demo::new("chat", Channel::Chat);
    let mail = Demo::new("mail", Channel::Mail);
    let both = [&chat, &mail];
    let mut people = people(&both);
    let mut rights = authority(&[&chat]);
    let person = selected(&people, &both);
    let other = people
        .confirm_selection("user", "other", std::slice::from_ref(&chat.binding.peer))
        .unwrap();
    assert!(matches!(
        people
            .agent("user", "agent")
            .unwrap()
            .resolve("Thomas", None),
        Resolution::Ambiguous(_)
    ));
    {
        let session = session(&people, &rights, &both);
        let mut q = request();
        assert!(session.get(None, &q, None).is_err());
        assert!(session.get(Some(&other), &q, None).is_err());
        q.name = "unknown".into();
        assert!(session.get(Some(&person), &q, None).is_err());
        q = request();
        q.conversation = Some(mail.binding.conversation.clone());
        assert!(session.get(Some(&person), &q, None).is_err());
        q.conversation.as_mut().unwrap().account = chat.account().clone();
        q.conversation.as_mut().unwrap().id = "wrong".into();
        assert!(session.get(Some(&person), &q, None).is_err());
        q = request();
        q.sender = Some(mail.binding.peer.clone());
        assert!(session.get(Some(&person), &q, None).is_err());
    }
    let mut wrong = chat.route();
    wrong.binding.peer.id = "not-selected".into();
    let scoped = Session::new(&people, &rights, "user", "agent", &Days, vec![wrong]).unwrap();
    assert!(scoped.get(Some(&person), &request(), None).is_err());
    assert!(Session::new(&people, &rights, "wrong", "agent", &Days, vec![]).is_err());
    let principal = TrustedPrincipal::from_authenticated_agent("agent").unwrap();
    rights
        .replace_rights(&principal, Rights::default())
        .unwrap();
    assert!(
        session(&people, &rights, &both)
            .get(Some(&person), &request(), None)
            .is_err()
    );
    let ids = [chat.binding.peer.clone(), mail.binding.peer.clone()];
    let proposal = people
        .agent("user", "agent")
        .unwrap()
        .propose(Change::Unlink, &ids)
        .unwrap();
    people
        .confirm_change("user", "agent", proposal, Change::Unlink, &ids)
        .unwrap();
    let restored = authority(&both);
    assert!(
        session(&people, &restored, &both)
            .get(Some(&person), &request(), None)
            .is_err()
    );
    assert_eq!((chat.count(), mail.count()), (0, 0));
}

#[test]
fn groups_require_opt_in_and_selected_incoming_author() {
    let group = Demo::new("group", Channel::Group);
    let sources = [&group];
    let people = people(&sources);
    let rights = authority(&sources);
    let person = selected(&people, &sources);
    let session = session(&people, &rights, &sources);
    let mut q = request();
    assert!(session.get(Some(&person), &q, None).is_err());
    q.groups = true;
    q.direction = Some(Direction::Outgoing);
    assert!(session.get(Some(&person), &q, None).is_err());
    assert_eq!(group.count(), 0);
    q.direction = None;
    let page = session.get(Some(&person), &q, None).unwrap();
    assert_eq!(page.evidence.len(), 2);
    assert!(page.evidence.iter().all(|e| e.author == group.binding.peer));
}

#[test]
fn calendar_filters_metadata_and_latest_versions() {
    let mail = Demo::new("mail", Channel::Mail);
    let sources = [&mail];
    let people = people(&sources);
    let rights = authority(&sources);
    let person = selected(&people, &sources);
    let session = session(&people, &rights, &sources);
    let mut q = request();
    let day = |civil_day| When::Day {
        zone: "Synthetic/Zone".into(),
        civil_day,
    };
    q.when = day(0);
    let first = session.get(Some(&person), &q, None).unwrap();
    assert_eq!(first.evidence.len(), 3);
    assert!(first.evidence.iter().all(|e| e.attachments.is_empty()));
    q.when = day(1);
    let second = session.get(Some(&person), &q, None).unwrap();
    assert_eq!(second.evidence.len(), 1);
    assert_eq!(second.evidence[0].timestamp, 23 * 3600);
    q.when = day(2);
    assert!(session.get(Some(&person), &q, None).is_err());
    q = request();
    let obsolete = Term::Text("obsolete".into());
    let page = session.search(Some(&person), &q, obsolete, None).unwrap();
    assert!(page.evidence.is_empty());
    assert_eq!(
        page.coverage[&mail.binding.conversation].status,
        Status::Complete
    );
    let file = Term::File("pdf".into());
    assert!(
        session
            .search(Some(&person), &q, file.clone(), None)
            .is_err()
    );
    q.metadata = true;
    q.sender = Some(mail.binding.owner.clone());
    q.direction = Some(Direction::Outgoing);
    let page = session.search(Some(&person), &q, file, None).unwrap();
    assert_eq!(page.evidence.len(), 1);
    assert_eq!(page.evidence[0].message.id, "c");
    assert_eq!(page.evidence[0].attachments[0].filename, "Budget.PDF");
    q.sender = Some(mail.binding.peer.clone());
    assert!(session.get(Some(&person), &q, None).is_err());
    q.direction = Some(Direction::Incoming);
    q.when = When::Range(Window { start: 10, end: 11 });
    let text = Term::Text("TOPIC".into());
    let page = session.search(Some(&person), &q, text, None).unwrap();
    assert_eq!(page.evidence.len(), 2);
}

#[test]
fn bounded_merge_requeries_ties_and_rejects_snapshot_or_query_changes() {
    let mut chat = Demo::new("chat", Channel::Chat);
    chat.width = 1;
    let mail = Demo::new("mail", Channel::Mail);
    let both = [&chat, &mail];
    let people = people(&both);
    let rights = authority(&both);
    let person = selected(&people, &both);
    let live = session(&people, &rights, &both);
    let mut q = request();
    q.limit = 2;
    let first = live.timeline(Some(&person), &q, None).unwrap();
    assert_eq!(first.evidence.len(), 1);
    assert!(first.coverage.values().all(|r| r.more));
    let token = first.next.as_ref().unwrap();
    let mut changed = q.clone();
    changed.limit = 1;
    assert!(matches!(
        live.timeline(Some(&person), &changed, Some(token)),
        Err(RequestError::InvalidContinuation)
    ));
    assert!(live.get(Some(&person), &q, Some(token)).is_err());
    let another = session(&people, &rights, &both);
    assert!(another.timeline(Some(&person), &q, Some(token)).is_err());
    let singleton = selected(&people, &[&chat]);
    assert!(live.timeline(Some(&singleton), &q, Some(token)).is_err());
    assert_eq!((chat.count(), mail.count()), (1, 1));
    let mut page = live.timeline(Some(&person), &q, Some(token)).unwrap();
    let mut rows = first.evidence.clone();
    loop {
        assert!(!page.evidence.is_empty());
        assert!(page.evidence.len() <= q.limit);
        rows.extend(page.evidence);
        let Some(next) = page.next else { break };
        assert!(rows.len() < 6);
        page = live.timeline(Some(&person), &q, Some(&next)).unwrap();
    }
    assert_eq!(rows.len(), 6);
    assert!(rows.windows(2).all(|pair| {
        (pair[0].timestamp, &pair[0].message) < (pair[1].timestamp, &pair[1].message)
    }));
    chat.revision.store(2, Ordering::SeqCst);
    assert!(matches!(
        live.timeline(Some(&person), &q, Some(token)),
        Err(RequestError::InvalidContinuation)
    ));
    let fresh = live.timeline(Some(&person), &q, None).unwrap();
    assert_eq!(fresh.evidence[0].message.id, "b");
}

#[test]
fn malformed_observations_never_escape() {
    for case in [
        Case::BadParent,
        Case::BadAudience,
        Case::BadAuthor,
        Case::BadThread,
        Case::Conflict,
        Case::WrongFilter,
    ] {
        let mut mail = Demo::new("mail", Channel::Mail);
        mail.case = case;
        let sources = [&mail];
        let people = people(&sources);
        let rights = authority(&sources);
        let person = selected(&people, &sources);
        let live = session(&people, &rights, &sources);
        let mut q = request();
        q.metadata = true;
        if matches!(case, Case::WrongFilter) {
            q.direction = Some(Direction::Outgoing);
        }
        let page = live.get(Some(&person), &q, None).unwrap();
        assert!(page.evidence.is_empty());
        assert_eq!(
            page.coverage[&mail.binding.conversation].status,
            Status::Unavailable(Failure::InvalidProvenance)
        );
    }
}

#[test]
fn coverage_keeps_empty_gaps_and_failures_distinct_beside_healthy_data() {
    let healthy = Demo::new("chat", Channel::Chat);
    for case in [
        Case::Empty,
        Case::Gap,
        Case::Fail(Failure::Offline),
        Case::Fail(Failure::Timeout),
        Case::Fail(Failure::Unsupported),
        Case::Fail(Failure::AdapterError),
    ] {
        let mut mail = Demo::new("mail", Channel::Mail);
        mail.case = case;
        let both = [&healthy, &mail];
        let people = people(&both);
        let rights = authority(&both);
        let person = selected(&people, &both);
        let live = session(&people, &rights, &both);
        let page = live.get(Some(&person), &request(), None).unwrap();
        assert_eq!(
            page.coverage[&healthy.binding.conversation].status,
            Status::Complete
        );
        assert!(page.evidence.len() >= 3);
        let status = &page.coverage[&mail.binding.conversation].status;
        match case {
            Case::Empty => {
                assert_eq!(*status, Status::Complete);
                assert_eq!(page.evidence.len(), 3);
            }
            Case::Gap => {
                let Status::Partial(gap) = status else {
                    panic!()
                };
                assert_eq!(gap.missing, [Window { start: 0, end: 5 }]);
            }
            Case::Fail(error) => assert_eq!(*status, Status::Unavailable(error)),
            _ => unreachable!(),
        }
    }
}

#[test]
fn zero_budget_unknown_receipts_and_metadata_denial_do_not_read() {
    let mut chat = Demo::new("chat", Channel::Chat);
    chat.receipts = ReadReceipts::Unknown;
    let mail = Demo::new("mail", Channel::Mail);
    let both = [&chat, &mail];
    let people = people(&both);
    let rights = authority(&both);
    let person = selected(&people, &both);
    let mut expired = mail.route();
    expired.budget = Duration::ZERO;
    expired.metadata = false;
    let routes = vec![chat.route(), expired];
    let live = Session::new(&people, &rights, "user", "agent", &Days, routes).unwrap();
    let mut q = request();
    let page = live.get(Some(&person), &q, None).unwrap();
    assert_eq!(
        page.coverage[&chat.binding.conversation].status,
        Status::Unavailable(Failure::Unsupported)
    );
    assert_eq!(
        page.coverage[&mail.binding.conversation].status,
        Status::Unavailable(Failure::Timeout)
    );
    q.metadata = true;
    q.conversation = Some(mail.binding.conversation.clone());
    assert!(live.get(Some(&person), &q, None).is_err());
    assert_eq!((chat.count(), mail.count()), (0, 0));
}
