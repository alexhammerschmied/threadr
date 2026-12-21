//! Bounded, live, in-process context. Only the trusted host constructs sessions.

use crate::grants::{Authority, Disposition, TrustedPrincipal};
use crate::identity::{Agent, People, PersonRef, Resolution};
use crate::{
    Adapter, ConversationKind, ConversationRef, Direction, Evidence, Failure, IdentityRef,
    MessageRef, PartialReason, ReadReceipts, RequestError, Window, valid_metadata,
};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_ROUTES: usize = 16;
const MAX_PAGE: usize = 64;
const MAX_HISTORY: usize = 256;
const MAX_BUDGET: Duration = Duration::from_secs(30);

/// Civil day zero is 1970-01-01. Use the named zone's rules for each boundary.
pub trait Calendar {
    fn midnight(&self, zone: &str, civil_day: i32) -> Option<i64>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum When {
    Range(Window),
    Day { zone: String, civil_day: i32 },
}

impl When {
    fn window(&self, calendar: &dyn Calendar) -> Option<Window> {
        let window = match self {
            Self::Range(window) => *window,
            Self::Day { zone, civil_day } => {
                if zone.is_empty() || zone.len() > 128 {
                    return None;
                }
                Window {
                    start: calendar.midnight(zone, *civil_day)?,
                    end: calendar.midnight(zone, civil_day.checked_add(1)?)?,
                }
            }
        };
        window.valid().then_some(window)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub name: String,
    pub when: When,
    pub conversation: Option<ConversationRef>,
    pub direction: Option<Direction>,
    pub sender: Option<IdentityRef>,
    pub groups: bool,
    pub metadata: bool,
    pub limit: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Term {
    Text(String),
    File(String),
}

#[derive(Clone, Eq, PartialEq)]
enum Mode {
    Get,
    Search(Term),
    Timeline,
}

impl Mode {
    fn term(&self) -> Option<&Term> {
        match self {
            Self::Search(term) => Some(term),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Channel {
    Chat,
    Mail,
    Group,
}

/// Trusted host policy, never supplied by a query or inferred from observations.
#[derive(Clone)]
pub struct Binding {
    pub conversation: ConversationRef,
    pub owner: IdentityRef,
    pub peer: IdentityRef,
    pub channel: Channel,
}

impl Binding {
    fn valid(&self) -> bool {
        self.conversation.valid()
            && self.owner.valid()
            && self.peer.valid()
            && self.owner != self.peer
            && self.owner.account == self.conversation.account
            && self.peer.account == self.conversation.account
    }

    fn directions(&self, query: &Request) -> Option<Option<Direction>> {
        let accepts = |direction, author: &IdentityRef| {
            query.direction.is_none_or(|wanted| wanted == direction)
                && query.sender.as_ref().is_none_or(|wanted| wanted == author)
        };
        let incoming = accepts(Direction::Incoming, &self.peer);
        let outgoing = self.channel != Channel::Group && accepts(Direction::Outgoing, &self.owner);
        match (incoming, outgoing) {
            (true, true) => Some(None),
            (true, false) => Some(Some(Direction::Incoming)),
            (false, true) => Some(Some(Direction::Outgoing)),
            (false, false) => None,
        }
    }
}

pub struct Route<'a> {
    pub binding: Binding,
    pub source: &'a dyn Live,
    pub metadata: bool,
    pub budget: Duration,
}

/// Direct and mail rows require exactly one recipient. Group rows omit audience.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub evidence: Evidence,
    pub recipients: Vec<IdentityRef>,
}

/// A missing value is a tombstone for the full stable message key.
pub struct Version {
    pub message: MessageRef,
    pub number: u64,
    pub value: Option<Record>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Gap {
    pub reason: PartialReason,
    pub missing: Vec<Window>,
}

pub struct Batch {
    pub revision: u64,
    pub rows: Vec<Record>,
    pub more: bool,
    pub gap: Option<Gap>,
}

pub type Position = (i64, MessageRef);

/// Enforce all fields before reading. Direction already incorporates sender scope.
pub struct Scan<'a> {
    pub binding: &'a Binding,
    pub window: Window,
    pub direction: Option<Direction>,
    pub metadata: bool,
    pub term: Option<&'a Term>,
    pub after: Option<&'a Position>,
    pub revision: Option<u64>,
    pub limit: usize,
    pub deadline: Instant,
}

/// Fresh, scoped, silent prefix in (instant, full message key) order. A revision
/// identifies the entire scoped history, not just this page. Never reuse one.
pub trait Live: Adapter + Sync {
    fn read_silent(&self, scan: &Scan<'_>) -> Result<Batch, Failure>;
}

fn order(a: &Evidence, b: &Evidence) -> std::cmp::Ordering {
    (a.timestamp, &a.message).cmp(&(b.timestamp, &b.message))
}

fn contains(text: &str, needle: &str) -> bool {
    !needle.is_empty()
        && text
            .as_bytes()
            .windows(needle.len())
            .any(|part| part.eq_ignore_ascii_case(needle.as_bytes()))
}

impl Scan<'_> {
    fn valid_record(&self, row: &Record) -> bool {
        let item = &row.evidence;
        let binding = self.binding;
        let (author, recipient) = match item.direction {
            Direction::Incoming => (&binding.peer, &binding.owner),
            Direction::Outgoing => (&binding.owner, &binding.peer),
        };
        let audience = match binding.channel {
            Channel::Group => {
                item.kind == ConversationKind::Group
                    && item.direction == Direction::Incoming
                    && row.recipients.is_empty()
            }
            Channel::Chat | Channel::Mail => {
                item.kind == ConversationKind::Direct
                    && row.recipients.as_slice() == std::slice::from_ref(recipient)
            }
        };
        audience
            && &item.author == author
            && item.message.valid()
            && item.message.conversation == binding.conversation
            && item.message.id.len() <= 256
            && item
                .message
                .thread
                .as_ref()
                .is_none_or(|t| t.id.len() <= 256)
            && item.excerpt.len() <= 2048
            && (self.metadata || item.attachments.is_empty())
            && item.attachments.len() <= 16
            && valid_metadata(&item.message, &item.attachments)
            && item.attachments.iter().all(|file| {
                file.reference.id.len() <= 256
                    && !file.filename.is_empty()
                    && file.filename.len() <= 512
                    && file
                        .media_type
                        .as_ref()
                        .is_none_or(|mime| mime.len() <= 128)
            })
    }

    fn matches(&self, item: &Evidence) -> bool {
        self.window.contains(item.timestamp)
            && self.direction.is_none_or(|d| d == item.direction)
            && self
                .after
                .is_none_or(|(time, key)| (item.timestamp, &item.message) > (*time, key))
            && match self.term {
                None => true,
                Some(Term::Text(text)) => contains(&item.excerpt, text),
                Some(Term::File(text)) => {
                    self.metadata
                        && item.attachments.iter().any(|file| {
                            contains(&file.filename, text)
                                || file.media_type.as_ref().is_some_and(|s| contains(s, text))
                        })
                }
            }
    }

    /// Synthetic source-side projection of a bounded, already authorized history.
    /// Resolve all versions before applying filters, including the cursor boundary.
    pub fn project(&self, revision: u64, history: Vec<Version>) -> Result<Batch, Failure> {
        if history.len() > MAX_HISTORY || self.limit == 0 || self.limit > MAX_PAGE {
            return Err(Failure::LimitExceeded);
        }
        let mut versions = BTreeMap::new();
        for version in history {
            if Instant::now() >= self.deadline {
                return Err(Failure::Timeout);
            }
            if version.number == 0
                || !version.message.valid()
                || version.message.conversation != self.binding.conversation
                || version.value.as_ref().is_some_and(|row| {
                    row.evidence.message != version.message || !self.valid_record(row)
                })
            {
                return Err(Failure::InvalidProvenance);
            }
            let key = (version.message, version.number);
            if let Some(previous) = versions.get(&key)
                && previous != &version.value
            {
                return Err(Failure::InvalidProvenance);
            }
            versions.insert(key, version.value);
        }
        let mut latest = BTreeMap::new();
        for ((key, _), value) in versions {
            latest.insert(key, value);
        }
        let mut rows: Vec<_> = latest
            .into_values()
            .flatten()
            .filter(|row| self.matches(&row.evidence))
            .collect();
        rows.sort_by(|a, b| order(&a.evidence, &b.evidence));
        let more = rows.len() > self.limit;
        rows.truncate(self.limit);
        Ok(Batch {
            revision,
            rows,
            more,
            gap: None,
        })
    }
}

fn read(route: &Route<'_>, mut scan: Scan<'_>) -> Result<Batch, Failure> {
    let source = route.source;
    if Instant::now() >= scan.deadline {
        return Err(Failure::Timeout);
    }
    if source.account() != &scan.binding.conversation.account {
        return Err(Failure::InvalidProvenance);
    }
    let caps = source.capabilities();
    let limits = caps.message_windows.ok_or(Failure::Unsupported)?;
    if caps.read_receipts != ReadReceipts::Silent || (scan.metadata && !caps.attachment_metadata) {
        return Err(Failure::Unsupported);
    }
    scan.limit = scan.limit.min(limits.max_page_size as usize);
    if scan.limit == 0
        || scan.window.end.abs_diff(scan.window.start) > limits.max_window_seconds
        || limits
            .earliest_timestamp
            .is_some_and(|t| scan.window.start < t)
    {
        return Err(Failure::LimitExceeded);
    }
    if Instant::now() >= scan.deadline {
        return Err(Failure::Timeout);
    }
    let result = source.read_silent(&scan);
    if Instant::now() >= scan.deadline {
        return Err(Failure::Timeout);
    }
    let mut batch = result?;
    if batch.revision == 0
        || batch.rows.len() > scan.limit
        || (batch.more && batch.rows.is_empty())
        || batch.gap.as_ref().is_some_and(|gap| {
            gap.missing.len() > 16 || gap.missing.iter().any(|w| !scan.window.encloses(*w))
        })
    {
        return Err(Failure::InvalidProvenance);
    }
    let mut seen = BTreeMap::new();
    for row in &batch.rows {
        if !scan.valid_record(row)
            || !scan.matches(&row.evidence)
            || seen
                .insert(&row.evidence.message, row)
                .is_some_and(|old| old != row)
        {
            return Err(Failure::InvalidProvenance);
        }
    }
    batch.rows.sort_by(|a, b| order(&a.evidence, &b.evidence));
    batch.rows.dedup();
    Ok(batch)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Status {
    Complete,
    Partial(Gap),
    Unavailable(Failure),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub status: Status,
    pub more: bool,
}

struct State {
    snapshot: Result<(u64, Option<Gap>), Failure>,
    after: Option<Position>,
}

/// Opaque and session-local. Positions and revisions only, never cached rows.
pub struct Cursor {
    session: Rc<()>,
    issued: Instant,
    request: Request,
    mode: Mode,
    window: Window,
    person: BTreeSet<IdentityRef>,
    states: BTreeMap<ConversationRef, State>,
}

pub struct Page {
    pub evidence: Vec<Evidence>,
    pub coverage: BTreeMap<ConversationRef, Report>,
    pub next: Option<Cursor>,
}

pub struct Session<'a> {
    instance: Rc<()>,
    agent: Agent<'a>,
    principal: TrustedPrincipal,
    authority: &'a Authority,
    calendar: &'a dyn Calendar,
    routes: Vec<Route<'a>>,
}

impl<'a> Session<'a> {
    /// Trusted dispatch only. Both authorities must belong to this connector user.
    pub fn new(
        people: &'a People<'a>,
        authority: &'a Authority,
        user: &str,
        agent: &str,
        calendar: &'a dyn Calendar,
        routes: Vec<Route<'a>>,
    ) -> Result<Self, Failure> {
        let principal = TrustedPrincipal::from_authenticated_agent(agent).ok_or(Failure::Denied)?;
        let agent = people.agent(user, agent)?;
        let mut rooms = BTreeSet::new();
        for route in &routes {
            if !route.binding.valid()
                || route.budget > MAX_BUDGET
                || !rooms.insert(&route.binding.conversation)
            {
                return Err(Failure::InvalidRequest);
            }
        }
        Ok(Self {
            instance: Rc::new(()),
            agent,
            principal,
            authority,
            calendar,
            routes,
        })
    }

    pub fn get(
        &self,
        person: Option<&PersonRef>,
        query: &Request,
        cursor: Option<&Cursor>,
    ) -> Result<Page, RequestError> {
        self.run(person, query, Mode::Get, cursor)
    }

    pub fn timeline(
        &self,
        person: Option<&PersonRef>,
        query: &Request,
        cursor: Option<&Cursor>,
    ) -> Result<Page, RequestError> {
        self.run(person, query, Mode::Timeline, cursor)
    }

    pub fn search(
        &self,
        person: Option<&PersonRef>,
        query: &Request,
        term: Term,
        cursor: Option<&Cursor>,
    ) -> Result<Page, RequestError> {
        self.run(person, query, Mode::Search(term), cursor)
    }

    fn run(
        &self,
        selection: Option<&PersonRef>,
        query: &Request,
        mode: Mode,
        cursor: Option<&Cursor>,
    ) -> Result<Page, RequestError> {
        use RequestError::{Denied, InvalidContinuation, InvalidQuery};
        let window = query.when.window(self.calendar).ok_or(InvalidQuery)?;
        if query.name.is_empty()
            || query.name.len() > 256
            || !(1..=MAX_PAGE).contains(&query.limit)
            || query.conversation.as_ref().is_some_and(|c| !c.valid())
            || query.sender.as_ref().is_some_and(|s| !s.valid())
            || mode.term().is_some_and(|term| {
                let (Term::Text(text) | Term::File(text)) = term;
                text.trim().is_empty()
                    || text.len() > 256
                    || (matches!(term, Term::File(_)) && !query.metadata)
            })
        {
            return Err(InvalidQuery);
        }
        let selection = selection.ok_or(Denied)?;
        let Resolution::Confirmed(contacts) = self.agent.resolve(&query.name, Some(selection))
        else {
            return Err(Denied);
        };
        let person: BTreeSet<_> = contacts.into_iter().map(|c| c.identity).collect();
        if let Some(old) = cursor
            && (!Rc::ptr_eq(&old.session, &self.instance)
                || old.issued.elapsed() >= crate::CURSOR_LIFETIME
                || old.request != *query
                || old.mode != mode
                || old.window != window
                || old.person != person)
        {
            return Err(InvalidContinuation);
        }
        let issued = cursor.map_or_else(Instant::now, |old| old.issued);
        let mut jobs = Vec::new();
        for route in &self.routes {
            let binding = &route.binding;
            let room = &binding.conversation;
            if !person.contains(&binding.peer)
                || query.conversation.as_ref().is_some_and(|c| c != room)
                || (binding.channel == Channel::Group && !query.groups)
                || (query.metadata && !route.metadata)
                || self
                    .authority
                    .check_read(&self.principal, &room.account, room)
                    .disposition
                    != Disposition::Allow
            {
                continue;
            }
            let Some(direction) = binding.directions(query) else {
                continue;
            };
            let state = cursor.and_then(|old| old.states.get(room));
            if cursor.is_some() && state.is_none() {
                return Err(InvalidContinuation);
            }
            let scan = Scan {
                binding,
                window,
                direction,
                metadata: query.metadata,
                term: mode.term(),
                after: state.and_then(|s| s.after.as_ref()),
                revision: state.and_then(|s| s.snapshot.as_ref().ok().map(|v| v.0)),
                limit: query.limit,
                deadline: Instant::now() + route.budget,
            };
            jobs.push((route, scan));
        }
        if cursor.is_some_and(|old| old.states.len() != jobs.len()) {
            return Err(InvalidContinuation);
        }
        if jobs.is_empty() {
            return Err(Denied);
        }
        if jobs.len() > MAX_ROUTES {
            return Err(InvalidQuery);
        }
        let results = thread::scope(|scope| {
            let mut workers = Vec::new();
            for (route, scan) in jobs {
                let room = scan.binding.conversation.clone();
                let worker = thread::Builder::new().spawn_scoped(scope, move || read(route, scan));
                workers.push((room, worker));
            }
            workers
                .into_iter()
                .map(|(room, worker)| {
                    let result = worker
                        .ok()
                        .and_then(|handle| handle.join().ok())
                        .unwrap_or(Err(Failure::AdapterError));
                    (room, result)
                })
                .collect::<Vec<_>>()
        });
        let mut next = Cursor {
            session: Rc::clone(&self.instance),
            issued,
            request: query.clone(),
            mode,
            window,
            person,
            states: BTreeMap::new(),
        };
        let mut coverage = BTreeMap::new();
        let mut evidence = Vec::new();
        let mut take = query.limit;
        for (room, result) in results {
            let old = cursor.and_then(|c| c.states.get(&room));
            let snapshot = result
                .as_ref()
                .map(|batch| (batch.revision, batch.gap.clone()))
                .map_err(|error| *error);
            if old.is_some_and(|state| state.snapshot != snapshot) {
                return Err(InvalidContinuation);
            }
            let state = State {
                snapshot,
                after: old.and_then(|s| s.after.clone()),
            };
            next.states.insert(room.clone(), state);
            let report = match result {
                Ok(batch) => {
                    // No unseen suffix can precede this many merged rows.
                    if batch.more {
                        take = take.min(batch.rows.len());
                    }
                    evidence.extend(batch.rows.into_iter().map(|row| row.evidence));
                    Report {
                        status: batch.gap.map_or(Status::Complete, Status::Partial),
                        more: batch.more,
                    }
                }
                Err(error) => Report {
                    status: Status::Unavailable(error),
                    more: false,
                },
            };
            coverage.insert(room, report);
        }
        evidence.sort_by(order);
        for item in evidence.iter().skip(take) {
            if let Some(report) = coverage.get_mut(&item.message.conversation) {
                report.more = true;
            }
        }
        evidence.truncate(take);
        for item in &evidence {
            if let Some(state) = next.states.get_mut(&item.message.conversation) {
                state.after = Some((item.timestamp, item.message.clone()));
            }
        }
        let mut more = false;
        for report in coverage.values_mut().filter(|report| report.more) {
            more = true;
            if report.status == Status::Complete {
                report.status = Status::Partial(Gap {
                    reason: PartialReason::Truncation,
                    missing: Vec::new(),
                });
            }
        }
        if cursor.is_some() && issued.elapsed() >= crate::CURSOR_LIFETIME {
            return Err(InvalidContinuation);
        }
        Ok(Page {
            evidence,
            coverage,
            next: more.then_some(next),
        })
    }
}
