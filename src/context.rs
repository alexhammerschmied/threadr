//! Bounded, live, in-process context. Only the trusted host constructs sessions.

use crate::grants::{Authority, Disposition, TrustedPrincipal};
use crate::identity::{Agent, People, PersonRef, Resolution};
use crate::{
    Adapter, ConversationKind, ConversationRef, Direction, Evidence, Failure, IdentityRef,
    MessageRef, PartialReason, ReadReceipts, RequestError, Window, valid_metadata,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_ROUTES: usize = 16;
const MAX_PAGE: usize = 64;
const MAX_HISTORY: usize = 256;
const MAX_SEGMENTS: usize = 16;
const MAX_EMITTED: usize = 4096;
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
#[derive(Clone)]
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
/// Check the requested revision before opening payloads. Cooperate with the
/// deadline and return typed failures; trusted adapters must not panic or log.
pub trait Live: Adapter + Sync {
    fn read_silent(&self, scan: &Scan<'_>) -> Result<Batch, Failure>;

    /// An empty, gap-free segment with more=true may certify that all instants
    /// before the returned exclusive boundary were scanned without a match.
    /// Keep the same scoped revision when continuing over the narrower suffix.
    fn read_segment(&self, scan: &Scan<'_>) -> Result<(Batch, Option<i64>), Failure> {
        self.read_silent(scan).map(|batch| (batch, None))
    }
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
    fn valid_key(&self, key: &MessageRef) -> bool {
        key.valid()
            && key.conversation == self.binding.conversation
            && key.id.len() <= 256
            && key.thread.as_ref().is_none_or(|t| t.id.len() <= 256)
    }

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
            && self.valid_key(&item.message)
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

    /// Check a structured envelope with empty payload fields before opening it.
    pub fn allows_header(&self, row: &Record) -> bool {
        self.valid_record(row) && self.in_scope(&row.evidence)
    }

    pub fn check_revision(&self, revision: u64) -> Result<(), Failure> {
        if revision == 0 || self.revision.is_some_and(|expected| expected != revision) {
            return Err(Failure::InvalidProvenance);
        }
        Ok(())
    }

    fn in_scope(&self, item: &Evidence) -> bool {
        self.window.contains(item.timestamp)
            && self.direction.is_none_or(|d| d == item.direction)
            && self
                .after
                .is_none_or(|(time, key)| (item.timestamp, &item.message) > (*time, key))
    }

    fn matches(&self, item: &Evidence) -> bool {
        self.in_scope(item)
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
        self.check_revision(revision)?;
        if history.len() > MAX_HISTORY || self.limit == 0 || self.limit > MAX_PAGE {
            return Err(Failure::LimitExceeded);
        }
        let mut versions = BTreeMap::new();
        for version in history {
            if Instant::now() >= self.deadline {
                return Err(Failure::Timeout);
            }
            if version.number == 0
                || !self.valid_key(&version.message)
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

fn prefix(source: &dyn Live, scan: &mut Scan<'_>) -> Result<Batch, Failure> {
    for _ in 0..MAX_SEGMENTS {
        if Instant::now() >= scan.deadline {
            return Err(Failure::Timeout);
        }
        let result = source.read_segment(scan);
        if Instant::now() >= scan.deadline {
            return Err(Failure::Timeout);
        }
        let (batch, boundary) = result?;
        scan.check_revision(batch.revision)?;
        let Some(end) = boundary else {
            return Ok(batch);
        };
        if !batch.more
            || !batch.rows.is_empty()
            || batch.gap.is_some()
            || end <= scan.window.start
            || end >= scan.window.end
            || scan.after.is_some_and(|(time, _)| end <= *time)
        {
            return Err(Failure::InvalidProvenance);
        }
        scan.revision = Some(batch.revision);
        scan.window.start = end;
    }
    Err(Failure::LimitExceeded)
}

fn read(
    route: &Route<'_>,
    mut scan: Scan<'_>,
    known: &mut Option<Window>,
) -> Result<Batch, Failure> {
    let source = route.source;
    if Instant::now() >= scan.deadline {
        return Err(Failure::Timeout);
    }
    if source.account() != &scan.binding.conversation.account {
        return Err(Failure::InvalidProvenance);
    }
    let caps = source.capabilities();
    let limits = caps.message_windows.ok_or(Failure::Unsupported)?;
    scan.limit = scan.limit.min(limits.max_page_size as usize);
    let start = scan.window.start;
    if let Some(earliest) = limits.earliest_timestamp {
        scan.window.start = start.max(earliest.min(scan.window.end));
    }
    let missing = Window {
        start,
        end: scan.window.start,
    };
    *known = missing.valid().then_some(missing);
    if caps.read_receipts != ReadReceipts::Silent || (scan.metadata && !caps.attachment_metadata) {
        return Err(Failure::Unsupported);
    }
    if !scan.window.valid() {
        return Ok(Batch {
            revision: 0,
            rows: Vec::new(),
            more: false,
            gap: Some(Gap {
                reason: PartialReason::ProviderLimitation,
                missing: vec![missing],
            }),
        });
    }
    if scan.limit == 0 || scan.window.end.abs_diff(scan.window.start) > limits.max_window_seconds {
        return Err(Failure::LimitExceeded);
    }
    let mut batch = prefix(source, &mut scan)?;
    if batch.rows.len() > scan.limit
        || (batch.more && batch.rows.is_empty())
        || batch.gap.as_ref().is_some_and(|gap| {
            gap.missing.len() > 16 || gap.missing.iter().any(|w| !scan.window.encloses(*w))
        })
    {
        return Err(Failure::InvalidProvenance);
    }
    if missing.valid() {
        let gap = batch.gap.get_or_insert_with(|| Gap {
            reason: PartialReason::ProviderLimitation,
            missing: Vec::new(),
        });
        gap.missing.insert(0, missing);
    }
    let mut seen = BTreeSet::new();
    let mut previous = None;
    for row in &batch.rows {
        if !scan.valid_record(row)
            || !scan.matches(&row.evidence)
            || !seen.insert(&row.evidence.message)
            || previous.is_some_and(|last| !order(last, &row.evidence).is_lt())
        {
            return Err(Failure::InvalidProvenance);
        }
        previous = Some(&row.evidence);
    }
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
    /// Known inaccessible prefix, even if the remaining scan failed.
    pub missing_prefix: Option<Window>,
    pub more: bool,
}

#[derive(Clone, Default)]
struct Progress {
    after: Option<Position>,
    emitted: BTreeSet<MessageRef>,
    pending: VecDeque<Position>,
    suffix: Option<bool>,
}

impl Progress {
    fn observe(&mut self, batch: &Batch, floor: Option<&Position>) -> Result<(), RequestError> {
        let positions: VecDeque<_> = batch
            .rows
            .iter()
            .map(|row| (row.evidence.timestamp, row.evidence.message.clone()))
            .collect();
        if positions.iter().any(|position| {
            floor.is_some_and(|last| position <= last) || self.emitted.contains(&position.1)
        }) || self.pending.iter().zip(&positions).any(|(a, b)| a != b)
        {
            return Err(RequestError::InvalidContinuation);
        }
        // A shorter provider page must still promise the known remainder.
        if positions.len() < self.pending.len() {
            return if batch.more {
                Ok(())
            } else {
                Err(RequestError::InvalidContinuation)
            };
        }
        let extends = positions.len() > self.pending.len() || batch.more;
        if self.suffix.is_some_and(|promised| promised != extends) {
            return Err(RequestError::InvalidContinuation);
        }
        self.pending = positions;
        self.suffix = Some(batch.more);
        Ok(())
    }
}

struct State {
    snapshot: Result<(u64, Option<Gap>), (Failure, Option<Window>)>,
    progress: Progress,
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
        self.run(person, query, Mode::Get, cursor, Instant::now)
    }

    pub fn timeline(
        &self,
        person: Option<&PersonRef>,
        query: &Request,
        cursor: Option<&Cursor>,
    ) -> Result<Page, RequestError> {
        self.run(person, query, Mode::Timeline, cursor, Instant::now)
    }

    pub fn search(
        &self,
        person: Option<&PersonRef>,
        query: &Request,
        term: Term,
        cursor: Option<&Cursor>,
    ) -> Result<Page, RequestError> {
        self.run(person, query, Mode::Search(term), cursor, Instant::now)
    }

    fn run(
        &self,
        selection: Option<&PersonRef>,
        query: &Request,
        mode: Mode,
        cursor: Option<&Cursor>,
        clock: impl Fn() -> Instant,
    ) -> Result<Page, RequestError> {
        use RequestError::{Denied, InvalidContinuation, InvalidQuery};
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
        let person = self.agent.preflight(selection).ok_or(Denied)?;
        let expired = || {
            let Some(old) = cursor else { return false };
            clock().duration_since(old.issued) >= crate::CURSOR_LIFETIME
        };
        if let Some(old) = cursor
            && (!Rc::ptr_eq(&old.session, &self.instance)
                || old.request != *query
                || old.mode != mode
                || old.person != person)
        {
            return Err(InvalidContinuation);
        }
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
            jobs.push((route, direction, state));
        }
        if expired() || cursor.is_some_and(|old| old.states.len() != jobs.len()) {
            return Err(InvalidContinuation);
        }
        if jobs.is_empty() {
            return Err(Denied);
        }
        if jobs.len() > MAX_ROUTES {
            return Err(InvalidQuery);
        }
        let window = query.when.window(self.calendar).ok_or(InvalidQuery)?;
        if expired() || cursor.is_some_and(|old| old.window != window) {
            return Err(InvalidContinuation);
        }
        if !matches!(
            self.agent.resolve(&query.name, Some(selection)),
            Resolution::Confirmed(_)
        ) {
            return Err(Denied);
        }
        if expired() {
            return Err(InvalidContinuation);
        }
        let results = thread::scope(|scope| {
            let mut workers = Vec::new();
            let mut accounts = BTreeMap::<_, Vec<_>>::new();
            let start = Instant::now();
            for (route, direction, state) in jobs {
                let account = &route.binding.conversation.account;
                let scan = Scan {
                    binding: &route.binding,
                    window,
                    direction,
                    metadata: query.metadata,
                    term: mode.term(),
                    after: state.and_then(|s| s.progress.after.as_ref()),
                    revision: state.and_then(|s| s.snapshot.as_ref().ok().map(|v| v.0)),
                    limit: query.limit,
                    deadline: start + route.budget,
                };
                accounts.entry(account).or_default().push((route, scan));
            }
            for scans in accounts.into_values() {
                let mut rooms = Vec::new();
                let mut deadline = start + MAX_BUDGET;
                for (route, scan) in &scans {
                    rooms.push(route.binding.conversation.clone());
                    deadline = deadline.min(scan.deadline);
                }
                let worker = thread::Builder::new().spawn_scoped(scope, move || {
                    let mut batches = Vec::new();
                    for (route, mut scan) in scans {
                        scan.deadline = deadline;
                        let mut known = None;
                        let result = read(route, scan, &mut known);
                        batches.push((result, known));
                    }
                    batches
                });
                workers.push((rooms, worker));
            }
            let mut results = Vec::new();
            for (rooms, worker) in workers {
                let mut batches = worker
                    .ok()
                    .and_then(|handle| handle.join().ok())
                    .into_iter()
                    .flatten();
                for room in rooms {
                    let batch = batches.next().unwrap_or((Err(Failure::AdapterError), None));
                    results.push((room, batch));
                }
            }
            results
        });
        let mut states = BTreeMap::new();
        let mut coverage = BTreeMap::new();
        let mut evidence = Vec::new();
        let floor = cursor.and_then(|old| {
            old.states
                .values()
                .filter_map(|state| state.progress.after.as_ref())
                .max()
        });
        let mut take = query.limit;
        for (room, (result, missing_prefix)) in results {
            let old = cursor.and_then(|c| c.states.get(&room));
            let snapshot = result
                .as_ref()
                .map(|batch| (batch.revision, batch.gap.clone()))
                .map_err(|error| (*error, missing_prefix));
            if old.is_some_and(|state| state.snapshot != snapshot) {
                return Err(InvalidContinuation);
            }
            let mut progress = old.map(|s| s.progress.clone()).unwrap_or_default();
            if let Ok(batch) = &result {
                progress.observe(batch, floor)?;
            }
            let state = State { snapshot, progress };
            states.insert(room.clone(), state);
            let report = match result {
                Ok(batch) => {
                    // No unseen suffix can precede this many merged rows.
                    if batch.more {
                        take = take.min(batch.rows.len());
                    }
                    evidence.extend(batch.rows.into_iter().map(|row| row.evidence));
                    Report {
                        status: batch.gap.map_or(Status::Complete, Status::Partial),
                        missing_prefix,
                        more: batch.more,
                    }
                }
                Err(error) => Report {
                    status: Status::Unavailable(error),
                    missing_prefix,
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
            if let Some(state) = states.get_mut(&item.message.conversation) {
                let progress = &mut state.progress;
                if progress.emitted.len() >= MAX_EMITTED {
                    return Err(InvalidContinuation);
                }
                progress.emitted.insert(item.message.clone());
                progress.after = progress.pending.pop_front();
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
        if expired() {
            return Err(InvalidContinuation);
        }
        let next = more.then(|| Cursor {
            session: Rc::clone(&self.instance),
            request: query.clone(),
            mode,
            window,
            person,
            states,
            issued: cursor.map_or_else(clock, |old| old.issued),
        });
        Ok(Page {
            evidence,
            coverage,
            next,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::{Action, Rights};
    use crate::identity::{Access, ContactSource};
    use crate::{AccountRef, Contact, SearchLimits, SessionState, SourceCapabilities, SourceId};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Probe {
        account: AccountRef,
        calls: AtomicUsize,
        midnights: AtomicUsize,
        reads: AtomicUsize,
    }

    impl Adapter for Probe {
        fn account(&self) -> &AccountRef {
            self.calls.fetch_add(1, Ordering::SeqCst);
            &self.account
        }

        fn capabilities(&self) -> SourceCapabilities {
            self.calls.fetch_add(1, Ordering::SeqCst);
            SourceCapabilities {
                contacts: true,
                message_windows: Some(SearchLimits {
                    max_window_seconds: 30,
                    max_page_size: 2,
                    earliest_timestamp: None,
                }),
                attachment_metadata: false,
                read_receipts: ReadReceipts::Silent,
                required_session_state: SessionState::None,
            }
        }
    }

    impl ContactSource for Probe {
        fn contact(&self, id: &IdentityRef) -> Option<Contact> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Some(Contact {
                identity: id.clone(),
                label: "Thomas".into(),
            })
        }
    }

    impl Calendar for Probe {
        fn midnight(&self, _: &str, day: i32) -> Option<i64> {
            self.midnights.fetch_add(1, Ordering::SeqCst);
            Some(i64::from(day) * 30)
        }
    }

    impl Live for Probe {
        fn read_silent(&self, scan: &Scan<'_>) -> Result<Batch, Failure> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut history = Vec::new();
            for (id, number, timestamp) in [("a", 1, 10), ("b", 1, 11), ("b", 2, 20), ("c", 1, 12)]
            {
                let message = MessageRef {
                    conversation: scan.binding.conversation.clone(),
                    thread: None,
                    id: id.into(),
                };
                history.push(Version {
                    message: message.clone(),
                    number,
                    value: Some(Record {
                        recipients: vec![scan.binding.owner.clone()],
                        evidence: Evidence {
                            message,
                            author: scan.binding.peer.clone(),
                            timestamp,
                            kind: ConversationKind::Direct,
                            direction: Direction::Incoming,
                            excerpt: "topic".into(),
                            attachments: Vec::new(),
                        },
                    }),
                });
            }
            let batch = scan.project(1, history);
            self.reads.fetch_add(1, Ordering::SeqCst);
            batch
        }
    }

    #[test]
    fn expiry_precedes_refresh_and_latest_envelope_precedes_filtering() {
        let account = AccountRef {
            source: SourceId("chat".into()),
            id: "local".into(),
        };
        let source = Probe {
            account: account.clone(),
            calls: AtomicUsize::new(0),
            midnights: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        };
        let peer = IdentityRef {
            account: account.clone(),
            id: "peer".into(),
        };
        let room = ConversationRef {
            account: account.clone(),
            id: "room".into(),
        };
        let mut people = People::new("user", [&source as &dyn ContactSource]).unwrap();
        let mut access = Access::default();
        access.people_read.insert(account.clone());
        access.identities.insert(peer.clone());
        people.set_access("agent", access);
        let person = people
            .confirm_selection("user", "agent", std::slice::from_ref(&peer))
            .unwrap();
        let mut rights = Rights::default();
        assert!(rights.allow_conversation(Action::Read, room.clone()));
        let mut authority = Authority::default();
        let principal = TrustedPrincipal::from_authenticated_agent("agent").unwrap();
        authority.replace_rights(&principal, rights).unwrap();
        let route = Route {
            binding: Binding {
                conversation: room,
                owner: IdentityRef {
                    account,
                    id: "me".into(),
                },
                peer,
                channel: Channel::Chat,
            },
            source: &source,
            metadata: false,
            budget: Duration::from_secs(10),
        };
        let live =
            Session::new(&people, &authority, "user", "agent", &source, vec![route]).unwrap();
        let query = Request {
            name: "Thomas".into(),
            when: When::Range(Window { start: 0, end: 20 }),
            conversation: None,
            direction: None,
            sender: None,
            groups: false,
            metadata: false,
            limit: 1,
        };
        let start = Instant::now();
        let run = |cursor: Option<&Cursor>, age| {
            live.run(Some(&person), &query, Mode::Get, cursor, || start + age)
        };
        let first = run(None, Duration::ZERO).unwrap();
        assert_eq!(first.evidence[0].message.id, "a");
        let token = first.next.as_ref();
        let second = run(token, crate::CURSOR_LIFETIME - Duration::from_secs(1)).unwrap();
        assert_eq!(second.evidence[0].message.id, "c");
        assert!(second.next.is_none());
        let before = source.calls.load(Ordering::SeqCst);
        assert!(matches!(
            run(token, crate::CURSOR_LIFETIME),
            Err(RequestError::InvalidContinuation)
        ));
        assert_eq!(source.calls.load(Ordering::SeqCst), before);

        let day = Request {
            when: When::Day {
                zone: "Synthetic/Zone".into(),
                civil_day: 0,
            },
            ..query
        };
        let reads = source.reads.load(Ordering::SeqCst);
        let published = start + Duration::from_secs(301);
        let run_day = |cursor: Option<&Cursor>, age: Duration| {
            live.run(Some(&person), &day, Mode::Get, cursor, || {
                if source.reads.load(Ordering::SeqCst) == reads {
                    start
                } else {
                    published + age
                }
            })
        };
        let first = run_day(None, Duration::ZERO).unwrap();
        let token = first.next.as_ref().unwrap();
        assert_eq!(token.issued, published);
        let immediate = run_day(Some(token), Duration::ZERO).unwrap();
        assert_eq!(immediate.evidence[0].message.id, "c");
        let last_second = crate::CURSOR_LIFETIME - Duration::from_secs(1);
        let resumed = run_day(Some(token), last_second).unwrap();
        let next = resumed.next.as_ref().unwrap();
        assert_eq!(next.issued, published);
        let last = run_day(Some(next), last_second).unwrap();
        assert_eq!(last.evidence[0].message.id, "b");
        assert!(last.next.is_none());

        let before = source.calls.load(Ordering::SeqCst);
        let midnights = source.midnights.load(Ordering::SeqCst);
        for old in [token, next] {
            assert!(matches!(
                run_day(Some(old), crate::CURSOR_LIFETIME),
                Err(RequestError::InvalidContinuation)
            ));
        }
        assert_eq!(source.midnights.load(Ordering::SeqCst), midnights);
        assert_eq!(source.calls.load(Ordering::SeqCst), before);

        let cutoff = published + crate::CURSOR_LIFETIME;
        let result = live.run(Some(&person), &day, Mode::Get, Some(token), || {
            if source.midnights.load(Ordering::SeqCst) == midnights {
                cutoff - Duration::from_secs(1)
            } else {
                cutoff
            }
        });
        assert!(matches!(result, Err(RequestError::InvalidContinuation)));
        assert_eq!(source.midnights.load(Ordering::SeqCst), midnights + 2);
        assert_eq!(source.calls.load(Ordering::SeqCst), before);
    }
}
