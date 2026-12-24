use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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

#[derive(Default)]
struct CountedDays {
    calls: Cell<usize>,
    shift: Cell<i64>,
}

impl Calendar for CountedDays {
    fn midnight(&self, zone: &str, day: i32) -> Option<i64> {
        self.calls.set(self.calls.get() + 1);
        Some(Days.midnight(zone, day)? + self.shift.get())
    }
}

#[derive(Clone, Copy)]
enum Case {
    Normal,
    Empty,
    Gap,
    ChangingGap,
    Fail(Failure),
    BadParent,
    BadAudience,
    BadAuthor,
    BadThread,
    Conflict,
    WrongFilter,
    Late,
    Vanished,
    Backdated,
    Moved,
    Sparse,
    Stepped,
    Stalled,
    Canary,
    Disordered,
    LongMessage,
    LongThread,
}

const CANARY: &str = "synthetic-diagnostic-canary-71a8-29c3";

mod persistence;

struct Demo {
    revoke_on_read: bool,
    excerpt: String,
    binding: Binding,
    accounts: AtomicUsize,
    capabilities: AtomicUsize,
    contacts: AtomicUsize,
    reads: AtomicUsize,
    visits: Mutex<Vec<(String, Instant, std::thread::ThreadId)>>,
    revision: AtomicU64,
    receipts: ReadReceipts,
    barrier: Option<Arc<AtomicUsize>>,
    opened: AtomicUsize,
    files: AtomicUsize,
    earliest: Option<i64>,
    case: Case,
    width: u32,
    seconds: u64,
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
            revoke_on_read: false,
            excerpt: "shared topic".into(),
            binding: Binding {
                owner: identity("me"),
                peer: identity("peer"),
                conversation: ConversationRef {
                    account,
                    id: "room".into(),
                },
                channel,
            },
            accounts: AtomicUsize::new(0),
            capabilities: AtomicUsize::new(0),
            contacts: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            visits: Mutex::new(Vec::new()),
            revision: AtomicU64::new(1),
            receipts: ReadReceipts::Silent,
            barrier: None,
            opened: AtomicUsize::new(0),
            files: AtomicUsize::new(0),
            earliest: None,
            case: Case::Normal,
            width: 64,
            seconds: 200_000,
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

    fn calls(&self) -> [usize; 6] {
        [
            self.accounts.load(Ordering::SeqCst),
            self.capabilities.load(Ordering::SeqCst),
            self.contacts.load(Ordering::SeqCst),
            self.count(),
            self.opened.load(Ordering::SeqCst),
            self.files.load(Ordering::SeqCst),
        ]
    }

    fn payloads(&self) -> (usize, usize) {
        (
            self.opened.load(Ordering::SeqCst),
            self.files.load(Ordering::SeqCst),
        )
    }

    fn row(&self, scan: &Scan<'_>, id: &str, time: i64, outgoing: bool) -> Option<Record> {
        let binding = &self.binding;
        let group = binding.channel == Channel::Group;
        let message = MessageRef {
            conversation: scan.binding.conversation.clone(),
            thread: Some(ThreadRef {
                conversation: scan.binding.conversation.clone(),
                id: "thread".into(),
            }),
            id: id.into(),
        };
        let (author, recipient, direction) = if outgoing {
            (&binding.owner, &binding.peer, Direction::Outgoing)
        } else {
            (&binding.peer, &binding.owner, Direction::Incoming)
        };
        let mut row = Record {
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
                excerpt: String::new(),
                attachments: Vec::new(),
            },
        };
        if id == "stranger" {
            row.evidence.author.id = "another".into();
        }
        if id == "expanded" {
            row.recipients.push(binding.peer.clone());
        }
        if !scan.allows_header(&row) {
            return None;
        }
        self.opened.fetch_add(1, Ordering::SeqCst);
        row.evidence.excerpt = self.excerpt.clone();
        if scan.metadata {
            self.files.fetch_add(1, Ordering::SeqCst);
            row.evidence.attachments.push(AttachmentMetadata {
                reference: AttachmentRef {
                    message: row.evidence.message.clone(),
                    id: "file".into(),
                },
                filename: "Budget.PDF".into(),
                media_type: Some("application/pdf".into()),
                size_bytes: Some(12),
            });
        }
        Some(row)
    }
}

impl Adapter for Demo {
    fn account(&self) -> &AccountRef {
        self.accounts.fetch_add(1, Ordering::SeqCst);
        &self.binding.conversation.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        self.capabilities.fetch_add(1, Ordering::SeqCst);
        SourceCapabilities {
            contacts: true,
            message_windows: Some(SearchLimits {
                max_window_seconds: self.seconds,
                max_page_size: self.width,
                earliest_timestamp: self.earliest,
            }),
            attachment_metadata: true,
            read_receipts: self.receipts,
            required_session_state: SessionState::None,
        }
    }
}

impl ContactSource for Demo {
    fn consent_current(&self, _: &IdentityRef) -> bool {
        !self.revoke_on_read || self.count() == 0
    }

    fn contact(&self, id: &IdentityRef) -> Option<Contact> {
        self.contacts.fetch_add(1, Ordering::SeqCst);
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
    fn read_segment(&self, scan: &Scan<'_>) -> Result<(Batch, Option<i64>), Failure> {
        let start = scan.window.start;
        let end = match self.case {
            Case::Stepped if start < 5 => 5,
            Case::Sparse | Case::Stepped | Case::Stalled => 10,
            _ => scan.window.end,
        };
        if start < end && end < scan.window.end {
            let mut segment = scan.clone();
            segment.window.end = end;
            let mut batch = self.read_silent(&segment)?;
            batch.more = true;
            let boundary = match self.case {
                Case::Stalled => scan.window.start,
                _ => segment.window.end,
            };
            return Ok((batch, Some(boundary)));
        }
        self.read_silent(scan).map(|batch| (batch, None))
    }

    fn read_silent(&self, scan: &Scan<'_>) -> Result<Batch, Failure> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.visits.lock().unwrap().push((
            scan.binding.conversation.id.clone(),
            scan.deadline,
            std::thread::current().id(),
        ));
        if let Some(barrier) = &self.barrier {
            barrier.fetch_add(1, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(2);
            while barrier.load(Ordering::SeqCst) < 2 {
                if Instant::now() >= until {
                    return Err(Failure::Timeout);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if let Case::Fail(error) = self.case {
            return Err(error);
        }
        let revision = self.revision.load(Ordering::SeqCst);
        scan.check_revision(revision)?;
        if matches!(self.case, Case::Empty)
            || (matches!(self.case, Case::Vanished) && scan.revision.is_some())
            || (matches!(self.case, Case::Backdated) && scan.revision.is_none())
        {
            return scan.project(revision, Vec::new());
        }
        if matches!(self.case, Case::Disordered) {
            let mut rows: Vec<_> = [("a", 30), ("b", 10), ("c", 20)]
                .into_iter()
                .filter_map(|(id, time)| self.row(scan, id, time, false))
                .collect();
            let more = rows.len() > scan.limit;
            rows.truncate(scan.limit);
            return Ok(Batch {
                revision,
                rows,
                more,
                gap: None,
            });
        }
        let mut history = Vec::new();
        for (id, time) in [
            ("a", 10),
            ("b", 10),
            ("c", 11),
            ("removed", 5),
            ("end", 23 * 3600),
            ("next", 48 * 3600),
            ("stranger", 10),
            ("expanded", 10),
        ] {
            let Some(mut row) = self.row(scan, id, time, id == "c") else {
                continue;
            };
            if id == "a" {
                let mut old = row.clone();
                old.evidence.excerpt = "obsolete".into();
                history.push(version(old.clone(), 1));
                history.push(version(row.clone(), 2));
                history.push(version(row.clone(), 2));
                if matches!(self.case, Case::Conflict) {
                    history.push(version(old, 2));
                }
                if revision == 3 {
                    row.evidence.excerpt = "edited".into();
                    history.push(version(row, 3));
                } else if revision > 1 {
                    history.push(Version {
                        message: row.evidence.message,
                        number: 3,
                        value: None,
                    });
                }
            } else {
                if id == "removed" {
                    let mut message = row.evidence.message.clone();
                    if matches!(self.case, Case::LongMessage) {
                        message.id = "x".repeat(257);
                    }
                    if matches!(self.case, Case::LongThread)
                        && let Some(thread) = &mut message.thread
                    {
                        thread.id = "x".repeat(257);
                    }
                    history.push(Version {
                        message,
                        number: 2,
                        value: None,
                    });
                }
                history.push(version(row, 1));
            }
        }
        let mut batch = scan.project(revision, history)?;
        if matches!(self.case, Case::Late) {
            std::thread::sleep(scan.deadline.saturating_duration_since(Instant::now()));
        }
        if matches!(self.case, Case::Gap)
            || (matches!(self.case, Case::ChangingGap) && scan.revision.is_none())
        {
            let start = scan.window.start.max(0);
            let end = scan.window.end.min(5);
            if start < end {
                batch.gap = Some(Gap {
                    reason: PartialReason::ProviderLimitation,
                    missing: vec![Window { start, end }],
                });
            }
        }
        let Some(row) = batch.rows.first_mut() else {
            return Ok(batch);
        };
        match self.case {
            Case::BadParent => {
                let file = row
                    .evidence
                    .attachments
                    .first_mut()
                    .ok_or(Failure::AdapterError)?;
                file.reference.message.id = "foreign".into();
            }
            Case::BadAudience => row.recipients.push(self.binding.peer.clone()),
            Case::BadAuthor => row.evidence.author = self.binding.owner.clone(),
            Case::BadThread => {
                let thread = row
                    .evidence
                    .message
                    .thread
                    .as_mut()
                    .ok_or(Failure::AdapterError)?;
                thread.conversation.id = "foreign".into();
            }
            Case::WrongFilter => {
                row.evidence.author = self.binding.peer.clone();
                row.evidence.direction = Direction::Incoming;
                row.recipients = vec![self.binding.owner.clone()];
            }
            Case::Backdated => row.evidence.timestamp = 1,
            Case::Moved if scan.after.is_some() => {
                row.evidence.message.id = "a".into();
                row.evidence.timestamp = 12;
            }
            Case::Canary => {
                row.evidence.excerpt = CANARY.into();
                row.evidence.timestamp = row
                    .evidence
                    .excerpt
                    .parse()
                    .map_err(|_| Failure::AdapterError)?;
            }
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
fn provider_revocation_during_scan_withholds_page_and_cursor() {
    let mut chat = Demo::new("chat", Channel::Chat);
    chat.revoke_on_read = true;
    let sources = [&chat];
    let people = people(&sources);
    let rights = authority(&sources);
    let person = selected(&people, &sources);
    let session = session(&people, &rights, &sources);
    let mut query = request();
    query.limit = 1;
    assert!(matches!(
        session.timeline(Some(&person), &query, None),
        Err(RequestError::Denied)
    ));
    assert!(chat.count() > 0);
}

#[test]
fn concurrent_silent_fanout_only_for_authorized_routes() {
    let gate = Arc::new(AtomicUsize::new(0));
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
    let [accounts, caps, contacts, _, _, _] = hidden.calls();
    let page = session.timeline(Some(&person), &request(), None).unwrap();
    assert_eq!(
        hidden.calls(),
        [accounts + 1, caps + 1, contacts + 1, 0, 0, 0]
    );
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
fn sibling_rooms_share_one_worker_and_the_smallest_eligible_budget() {
    for seconds in [10, 0] {
        let chat = Demo::new("chat", Channel::Chat);
        let mail = Demo::new("mail", Channel::Mail);
        let both = [&chat, &mail];
        let people = people(&both);
        let person = selected(&people, &both);
        let mut sibling = chat.route();
        sibling.binding.conversation.id = "sibling".into();
        sibling.budget = Duration::from_secs(seconds);
        let mut denied = chat.route();
        denied.binding.conversation.id = "denied".into();
        denied.budget = Duration::ZERO;
        let first = &chat.binding.conversation;
        let second = sibling.binding.conversation.clone();
        let hidden = denied.binding.conversation.clone();
        let healthy = &mail.binding.conversation;
        let mut rights = Rights::default();
        for room in [first, &second, healthy] {
            assert!(rights.allow_conversation(Action::Read, room.clone()));
        }
        let mut authority = Authority::default();
        let principal = TrustedPrincipal::from_authenticated_agent("agent").unwrap();
        authority.replace_rights(&principal, rights).unwrap();
        let routes = vec![chat.route(), denied, mail.route(), sibling];
        let live = Session::new(&people, &authority, "user", "agent", &Days, routes).unwrap();
        let page = live.timeline(Some(&person), &request(), None).unwrap();
        assert_eq!(page.coverage.len(), 3);
        assert!(!page.coverage.contains_key(&hidden));
        assert_eq!(page.coverage[healthy].status, Status::Complete);
        let visits = chat.visits.lock().unwrap();
        let independent = mail.visits.lock().unwrap();
        assert_eq!(mail.count(), 1);
        assert_eq!(independent.len(), 1);
        if seconds == 0 {
            assert_eq!(chat.count(), 0);
            assert!(visits.is_empty());
            assert_eq!(page.evidence.len(), 3);
            for room in [first, &second] {
                assert_eq!(
                    page.coverage[room].status,
                    Status::Unavailable(Failure::Timeout)
                );
            }
            continue;
        }
        assert_eq!(chat.count(), 2);
        assert_eq!(visits.len(), 2);
        assert_eq!(visits[0].0, first.id);
        assert_eq!(visits[1].0, second.id);
        assert_eq!(visits[0].1, visits[1].1);
        assert_eq!(visits[0].2, visits[1].2);
        assert_ne!(visits[0].2, independent[0].2);
        assert_eq!(visits[0].1 + Duration::from_secs(10), independent[0].1);
        assert_eq!(page.evidence.len(), 9);
        for room in [first, &second] {
            assert_eq!(page.coverage[room].status, Status::Complete);
            assert_eq!(
                page.evidence
                    .iter()
                    .filter(|item| &item.message.conversation == room)
                    .count(),
                3
            );
        }
    }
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
        let before = both.map(Demo::calls);
        assert!(session.get(None, &q, None).is_err());
        assert!(session.get(Some(&other), &q, None).is_err());
        assert_eq!(both.map(Demo::calls), before);
        q.name = "unknown".into();
        assert!(session.get(Some(&person), &q, None).is_err());
        q = request();
        q.conversation = Some(mail.binding.conversation.clone());
        let before = both.map(Demo::calls);
        assert!(session.get(Some(&person), &q, None).is_err());
        assert_eq!(both.map(Demo::calls), before);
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
    let before = both.map(Demo::calls);
    assert!(
        session(&people, &restored, &both)
            .get(Some(&person), &request(), None)
            .is_err()
    );
    assert_eq!(both.map(Demo::calls), before);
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
    let before = both.map(Demo::calls);
    let mut changed = q.clone();
    changed.limit = 1;
    assert!(matches!(
        live.timeline(Some(&person), &changed, Some(token)),
        Err(RequestError::InvalidContinuation)
    ));
    assert!(live.get(Some(&person), &q, Some(token)).is_err());
    let another = session(&people, &rights, &both);
    assert!(another.timeline(Some(&person), &q, Some(token)).is_err());
    assert_eq!(both.map(Demo::calls), before);
    let singleton = selected(&people, &[&chat]);
    let before = both.map(Demo::calls);
    assert!(live.timeline(Some(&singleton), &q, Some(token)).is_err());
    assert_eq!(both.map(Demo::calls), before);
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
    chat.revision.store(3, Ordering::SeqCst);
    let before = chat.payloads();
    assert!(matches!(
        live.timeline(Some(&person), &q, Some(token)),
        Err(RequestError::InvalidContinuation)
    ));
    assert_eq!(chat.payloads(), before);
    let edited = live.timeline(Some(&person), &q, None).unwrap();
    assert_eq!(edited.evidence[0].excerpt, "edited");
}

#[test]
fn same_revision_contradictions_invalidate_the_merge() {
    for case in [
        Case::Vanished,
        Case::Backdated,
        Case::Moved,
        Case::ChangingGap,
    ] {
        let mut chat = Demo::new("chat", Channel::Chat);
        chat.case = case;
        let mail = Demo::new("mail", Channel::Mail);
        let both = [&chat, &mail];
        let people = people(&both);
        let rights = authority(&both);
        let person = selected(&people, &both);
        let live = session(&people, &rights, &both);
        let mut q = request();
        q.limit = 1;
        let first = live.get(Some(&person), &q, None).unwrap();
        assert_eq!(first.evidence.len(), 1);
        let token = first.next.unwrap();
        assert!(matches!(
            live.get(Some(&person), &q, Some(&token)),
            Err(RequestError::InvalidContinuation)
        ));
        assert_eq!(chat.count(), 2);
    }
}

#[test]
fn revoke_and_restore_cannot_resume_an_old_session() {
    let chat = Demo::new("chat", Channel::Chat);
    let sources = [&chat];
    let people = people(&sources);
    let mut rights = authority(&sources);
    let person = selected(&people, &sources);
    let mut q = request();
    q.limit = 1;
    let first = session(&people, &rights, &sources)
        .get(Some(&person), &q, None)
        .unwrap();
    let token = first.next.unwrap();
    let principal = TrustedPrincipal::from_authenticated_agent("agent").unwrap();
    let mut restored = Rights::default();
    assert!(restored.allow_conversation(Action::Read, chat.binding.conversation.clone()));
    for policy in [Rights::default(), restored] {
        rights.replace_rights(&principal, policy).unwrap();
        let live = session(&people, &rights, &sources);
        assert!(live.get(Some(&person), &q, Some(&token)).is_err());
        assert_eq!(chat.count(), 1);
    }
}

#[test]
fn malformed_observations_never_escape() {
    for case in [
        Case::BadParent,
        Case::BadAudience,
        Case::BadAuthor,
        Case::BadThread,
        Case::Conflict,
        Case::LongMessage,
        Case::LongThread,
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
fn gaps_track_the_scan_window_even_without_matches_or_after_exhaustion() {
    let mut chat = Demo::new("chat", Channel::Chat);
    chat.case = Case::Gap;
    let mail = Demo::new("mail", Channel::Mail);
    let both = [&chat, &mail];
    let people = people(&both);
    let rights = authority(&both);
    let person = selected(&people, &both);
    let live = session(&people, &rights, &both);
    let chat_room = &chat.binding.conversation;
    let mail_room = &mail.binding.conversation;
    let partial = |start, end| {
        Status::Partial(Gap {
            reason: PartialReason::ProviderLimitation,
            missing: vec![Window { start, end }],
        })
    };
    for (start, end, expected) in [
        (0, 20, partial(0, 5)),
        (-2, 3, partial(0, 3)),
        (2, 4, partial(2, 4)),
        (3, 20, partial(3, 5)),
        (-5, 0, Status::Complete),
        (5, 20, Status::Complete),
    ] {
        let mut q = request();
        q.when = When::Range(Window { start, end });
        let term = Term::Text("absent".into());
        let page = live.search(Some(&person), &q, term, None).unwrap();
        assert!(page.evidence.is_empty());
        assert!(page.next.is_none());
        assert_eq!(page.coverage[chat_room].status, expected);
        assert_eq!(page.coverage[mail_room].status, Status::Complete);
        assert!(page.coverage.values().all(|report| !report.more));
    }

    let mut q = request();
    q.limit = 1;
    let mut cursor = None;
    for (room, id) in [
        (chat_room, "a"),
        (chat_room, "b"),
        (mail_room, "a"),
        (mail_room, "b"),
        (chat_room, "c"),
        (mail_room, "c"),
    ] {
        let page = live.timeline(Some(&person), &q, cursor.as_ref()).unwrap();
        assert_eq!(page.evidence.len(), 1);
        let message = &page.evidence[0].message;
        assert_eq!((&message.conversation, message.id.as_str()), (room, id));
        let done = room == mail_room && id == "c";
        assert_eq!(page.coverage[chat_room].status, partial(0, 5));
        assert_eq!(page.coverage[chat_room].more, id != "c");
        assert_eq!(page.coverage[mail_room].more, !done);
        assert_eq!(page.coverage[mail_room].status == Status::Complete, done);
        assert_eq!(page.next.is_none(), done);
        cursor = page.next;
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
    assert_eq!(mail.payloads(), (0, 0));
}

#[test]
fn exact_room_and_metadata_preflight_precede_even_contact_refresh() {
    let chat = Demo::new("chat", Channel::Chat);
    let mail = Demo::new("mail", Channel::Mail);
    let mut other = Demo::new("mail", Channel::Mail);
    other.binding.conversation.id = "ungranted".into();
    let both = [&chat, &mail];
    let people = people(&both);
    let rights = authority(&both);
    let person = selected(&people, &both);
    let mut restricted = mail.route();
    restricted.metadata = false;
    assert!(!restricted.budget.is_zero());
    let routes = vec![chat.route(), restricted, other.route()];
    let live = Session::new(&people, &rights, "user", "agent", &Days, routes).unwrap();
    let all = [&chat, &mail, &other];
    let before = all.map(Demo::calls);
    let mut q = request();
    q.conversation = Some(other.binding.conversation.clone());
    assert!(matches!(
        live.get(Some(&person), &q, None),
        Err(RequestError::Denied)
    ));
    q.metadata = true;
    q.conversation = Some(mail.binding.conversation.clone());
    assert!(matches!(
        live.get(Some(&person), &q, None),
        Err(RequestError::Denied)
    ));
    assert_eq!(all.map(Demo::calls), before);
    q.conversation = None;
    let page = live.get(Some(&person), &q, None).unwrap();
    assert_eq!(page.coverage.len(), 1);
    assert!(page.coverage.contains_key(&chat.binding.conversation));
    assert_eq!(chat.payloads(), (4, 4));
    let [accounts, caps, contacts, _, _, _] = before[1];
    assert_eq!(
        mail.calls(),
        [accounts + 1, caps + 1, contacts + 1, 0, 0, 0]
    );
    assert_eq!(other.calls(), [0; 6]);
}

#[test]
fn day_preflight_precedes_calendar_and_changed_midnights_precede_refresh() {
    let chat = Demo::new("chat", Channel::Chat);
    let sources = [&chat];
    let people = people(&sources);
    let rights = authority(&sources);
    let person = selected(&people, &sources);
    let calendar = CountedDays::default();
    let mut denied = chat.binding.conversation.clone();
    denied.id = "ungranted".into();
    let build = || {
        let mut restricted = chat.route();
        restricted.metadata = false;
        let mut hidden = chat.route();
        hidden.binding.conversation = denied.clone();
        let routes = vec![restricted, hidden];
        Session::new(&people, &rights, "user", "agent", &calendar, routes).unwrap()
    };
    let live = build();
    let mut q = request();
    q.when = When::Day {
        zone: "Synthetic/Zone".into(),
        civil_day: 0,
    };
    q.limit = 1;
    let before = chat.calls();
    assert!(matches!(
        live.get(None, &q, None),
        Err(RequestError::Denied)
    ));
    q.conversation = Some(denied.clone());
    assert!(matches!(
        live.get(Some(&person), &q, None),
        Err(RequestError::Denied)
    ));
    q.conversation = Some(chat.binding.conversation.clone());
    q.metadata = true;
    assert!(matches!(
        live.get(Some(&person), &q, None),
        Err(RequestError::Denied)
    ));
    assert_eq!(calendar.calls.get(), 0);
    assert_eq!(chat.calls(), before);

    q.metadata = false;
    let first = live.get(Some(&person), &q, None).unwrap();
    let token = first.next.as_ref().unwrap();
    assert_eq!(calendar.calls.get(), 2);
    assert_eq!(chat.count(), 1);
    let before = chat.calls();
    let foreign = build();
    assert!(matches!(
        foreign.get(Some(&person), &q, Some(token)),
        Err(RequestError::InvalidContinuation)
    ));
    assert_eq!(calendar.calls.get(), 2);
    assert_eq!(chat.calls(), before);
    calendar.shift.set(1);
    assert!(matches!(
        live.get(Some(&person), &q, Some(token)),
        Err(RequestError::InvalidContinuation)
    ));
    assert_eq!(calendar.calls.get(), 4);
    assert_eq!(chat.calls(), before);
}

#[test]
fn malformed_prefix_cannot_supply_evidence_or_advance() {
    let chat = Demo::new("chat", Channel::Chat);
    let mut mail = Demo::new("mail", Channel::Mail);
    mail.case = Case::Disordered;
    let both = [&chat, &mail];
    let people = people(&both);
    let rights = authority(&both);
    let person = selected(&people, &both);
    let live = session(&people, &rights, &both);
    let mut q = request();
    q.when = When::Range(Window { start: 0, end: 40 });
    q.limit = 2;
    let first = live.timeline(Some(&person), &q, None).unwrap();
    let token = first.next.as_ref().unwrap();
    let second = live.timeline(Some(&person), &q, Some(token)).unwrap();
    assert_eq!(first.evidence.len(), 2);
    assert_eq!(second.evidence.len(), 1);
    assert!(second.next.is_none());
    for page in [first, second] {
        let report = &page.coverage[&mail.binding.conversation];
        assert_eq!(
            report.status,
            Status::Unavailable(Failure::InvalidProvenance)
        );
        assert!(!report.more);
        assert!(
            page.evidence
                .iter()
                .all(|e| e.message.conversation == chat.binding.conversation)
        );
    }
    assert_eq!(mail.payloads(), (6, 0));
}

#[test]
fn suffix_failure_preserves_the_known_missing_prefix() {
    let chat = Demo::new("chat", Channel::Chat);
    for (seconds, failure) in [(10, Failure::LimitExceeded), (20, Failure::Offline)] {
        let mut mail = Demo::new("mail", Channel::Mail);
        mail.earliest = Some(10);
        mail.seconds = seconds;
        mail.case = Case::Fail(Failure::Offline);
        let both = [&chat, &mail];
        let people = people(&both);
        let rights = authority(&both);
        let person = selected(&people, &both);
        let live = session(&people, &rights, &both);
        let mut q = request();
        q.when = When::Range(Window { start: 0, end: 30 });
        let page = live.get(Some(&person), &q, None).unwrap();
        assert_eq!(page.evidence.len(), 3);
        assert_eq!(
            page.coverage[&chat.binding.conversation].status,
            Status::Complete
        );
        let report = &page.coverage[&mail.binding.conversation];
        assert_eq!(report.missing_prefix, Some(Window { start: 0, end: 10 }));
        assert_eq!(report.status, Status::Unavailable(failure));
        assert!(!report.more);
        assert_eq!(mail.count(), usize::from(seconds == 20));
        assert_eq!(mail.payloads(), (0, 0));
    }
}

#[test]
fn mixed_mail_envelopes_are_filtered_before_payload_access() {
    let mail = Demo::new("mail", Channel::Mail);
    let sources = [&mail];
    let people = people(&sources);
    let rights = authority(&sources);
    let person = selected(&people, &sources);
    let live = session(&people, &rights, &sources);
    let mut q = request();
    q.when = When::Range(Window { start: 10, end: 12 });
    q.sender = Some(mail.binding.peer.clone());
    for metadata in [false, true] {
        q.metadata = metadata;
        let page = live.get(Some(&person), &q, None).unwrap();
        let ids: Vec<_> = page
            .evidence
            .iter()
            .map(|e| e.message.id.as_str())
            .collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(mail.payloads(), if metadata { (4, 2) } else { (2, 0) });
    }
}

#[test]
fn late_and_failing_workers_leave_healthy_evidence_and_safe_diagnostics() {
    for case in [Case::Late, Case::Canary] {
        let chat = Demo::new("chat", Channel::Chat);
        let mut mail = Demo::new("mail", Channel::Mail);
        mail.case = case;
        let both = [&chat, &mail];
        let people = people(&both);
        let rights = authority(&both);
        let person = selected(&people, &both);
        let mut route = mail.route();
        route.budget = Duration::from_millis(250);
        let routes = vec![chat.route(), route];
        let live = Session::new(&people, &rights, "user", "agent", &Days, routes).unwrap();
        let page = live.get(Some(&person), &request(), None).unwrap();
        assert_eq!(mail.count(), 1);
        assert!(mail.payloads().0 > 0);
        assert_eq!(page.evidence.len(), 3);
        assert!(!format!("{:?}", page.coverage).contains(CANARY));
        assert!(page.evidence.iter().all(|e| !e.excerpt.contains(CANARY)));
        let failure = match case {
            Case::Late => Failure::Timeout,
            _ => Failure::AdapterError,
        };
        assert_eq!(
            page.coverage[&mail.binding.conversation].status,
            Status::Unavailable(failure)
        );
    }
}

#[test]
fn short_sparse_windows_finish_without_opening_out_of_scope_payloads() {
    for (case, start, end) in [
        (Case::Sparse, 0, 5),
        (Case::Sparse, 6, 10),
        (Case::Stepped, 0, 4),
        (Case::Stepped, 0, 5),
        (Case::Stepped, 6, 9),
        (Case::Stepped, 6, 10),
    ] {
        let mut mail = Demo::new("mail", Channel::Mail);
        mail.case = case;
        let sources = [&mail];
        let people = people(&sources);
        let rights = authority(&sources);
        let person = selected(&people, &sources);
        let live = session(&people, &rights, &sources);
        let mut q = request();
        q.when = When::Range(Window { start, end });
        q.metadata = true;
        let page = live.get(Some(&person), &q, None).unwrap();
        assert_eq!(mail.count(), 1);
        assert_eq!(mail.payloads(), (0, 0));
        assert!(page.evidence.is_empty());
        assert!(page.next.is_none());
        let report = &page.coverage[&mail.binding.conversation];
        assert_eq!(report.status, Status::Complete);
        assert!(!report.more);
    }
}

#[test]
fn sparse_resume_advances_before_and_at_the_cursor_without_losing_ties() {
    for (case, segments) in [(Case::Sparse, 2), (Case::Stepped, 3)] {
        let mut mail = Demo::new("mail", Channel::Mail);
        mail.case = case;
        let sources = [&mail];
        let people = people(&sources);
        let rights = authority(&sources);
        let person = selected(&people, &sources);
        let live = session(&people, &rights, &sources);
        let mut q = request();
        q.limit = 1;
        let mut cursor = None;
        for (id, time, more) in [("a", 10, true), ("b", 10, true), ("c", 11, false)] {
            let page = live.get(Some(&person), &q, cursor.as_ref()).unwrap();
            assert_eq!(page.evidence.len(), 1);
            let item = &page.evidence[0];
            assert_eq!((item.message.id.as_str(), item.timestamp), (id, time));
            let report = &page.coverage[&mail.binding.conversation];
            assert_eq!(report.more, more);
            assert_eq!(report.status == Status::Complete, !more);
            assert_eq!(page.next.is_some(), more);
            cursor = page.next;
        }
        assert_eq!(mail.count(), 3 * segments);
        assert_eq!(mail.revision.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn missing_prefix_and_sparse_segments_preserve_the_readable_suffix() {
    for case in [Case::Normal, Case::Sparse, Case::Stalled] {
        let chat = Demo::new("chat", Channel::Chat);
        let mut mail = Demo::new("mail", Channel::Mail);
        mail.case = case;
        if matches!(case, Case::Normal) {
            mail.earliest = Some(10);
        }
        let both = [&chat, &mail];
        let people = people(&both);
        let rights = authority(&both);
        let person = selected(&people, &both);
        let live = session(&people, &rights, &both);
        let term = Term::Text("topic".into());
        let page = live.search(Some(&person), &request(), term, None).unwrap();
        let report = &page.coverage[&mail.binding.conversation];
        assert_eq!(
            page.coverage[&chat.binding.conversation].status,
            Status::Complete
        );
        if matches!(case, Case::Stalled) {
            assert_eq!(
                report.status,
                Status::Unavailable(Failure::InvalidProvenance)
            );
            assert_eq!(page.evidence.len(), 3);
            assert_eq!(mail.count(), 1);
            continue;
        }
        assert_eq!(page.evidence.len(), 6);
        assert_eq!(
            page.evidence[2].message.conversation,
            mail.binding.conversation
        );
        assert!(!report.more);
        if matches!(case, Case::Sparse) {
            assert_eq!(report.status, Status::Complete);
            assert_eq!(mail.count(), 2);
        } else {
            assert_eq!(mail.payloads(), (3, 0));
            let Status::Partial(gap) = &report.status else {
                panic!("missing prefix not reported");
            };
            assert_eq!(gap.missing, [Window { start: 0, end: 10 }]);
        }
    }
}
