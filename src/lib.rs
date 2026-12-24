//! In-process, read-only connector contract. The connector owns current grants;
//! adapters supply live observations, not authorization. No transport is defined here.
//! Times are Unix seconds. Callers convert calendar dates to half-open windows.

#[cfg(all(feature = "query-cache", target_os = "linux"))]
pub mod cache;
pub mod context;
pub mod google_chat;
pub mod google_contacts;
pub mod grants;
pub mod identity;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SourceId(pub String);

impl SourceId {
    fn valid(&self) -> bool {
        !self.0.is_empty()
    }
}

// IDs are opaque and case-sensitive. Adapters must use the same canonical parent
// path for a resource on every read. Display labels never enter reference equality.
macro_rules! reference {
    ($name:ident, $parent:ident: $ty:ty) => {
        #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub struct $name {
            pub $parent: $ty,
            pub id: String,
        }

        impl $name {
            fn valid(&self) -> bool {
                self.$parent.valid() && !self.id.is_empty()
            }
        }
    };
}

reference!(AccountRef, source: SourceId);
reference!(IdentityRef, account: AccountRef);
reference!(ConversationRef, account: AccountRef);
reference!(ThreadRef, conversation: ConversationRef);

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MessageRef {
    pub conversation: ConversationRef,
    pub thread: Option<ThreadRef>,
    pub id: String,
}

impl MessageRef {
    fn valid(&self) -> bool {
        self.conversation.valid()
            && !self.id.is_empty()
            && self
                .thread
                .as_ref()
                .is_none_or(|thread| thread.valid() && thread.conversation == self.conversation)
    }
}

reference!(AttachmentRef, message: MessageRef);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Contact {
    pub identity: IdentityRef,
    pub label: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttachmentMetadata {
    pub reference: AttachmentRef,
    pub filename: String,
    pub media_type: Option<String>,
    pub size_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversationKind {
    Direct,
    Group,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Evidence {
    pub message: MessageRef,
    pub author: IdentityRef,
    pub timestamp: i64,
    pub kind: ConversationKind,
    pub direction: Direction,
    pub excerpt: String,
    pub attachments: Vec<AttachmentMetadata>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    pub start: i64,
    pub end: i64,
}

impl Window {
    fn valid(self) -> bool {
        self.start < self.end
    }

    fn contains(self, timestamp: i64) -> bool {
        self.start <= timestamp && timestamp < self.end
    }

    fn encloses(self, other: Self) -> bool {
        other.valid() && self.start <= other.start && other.end <= self.end
    }
}

/// The first context operation reads only incoming messages by selected authors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Query {
    pub window: Window,
    pub conversation: Option<ConversationRef>,
    pub include_groups: bool,
    pub attachment_metadata: bool,
    pub page_size: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AllowedConversations {
    /// All conversations on the adapter's account, not across accounts.
    All,
    Only(BTreeSet<ConversationRef>),
}

impl AllowedConversations {
    fn contains(&self, conversation: &ConversationRef) -> bool {
        match self {
            Self::All => true,
            Self::Only(allowed) => allowed.contains(conversation),
        }
    }
}

pub struct SourceQuery<'a> {
    pub authors: &'a BTreeSet<IdentityRef>,
    /// Effective query for this account, with metadata disabled if unsupported.
    pub query: &'a Query,
    /// Current account grant. Apply its intersection with `query.conversation`
    /// (if specified) before starting any message or inline metadata read, even
    /// on resume. Do not fetch outside that scope and filter afterward. If the
    /// scope cannot be enforced, return `Unavailable(Unsupported)` without reading.
    pub allowed_conversations: &'a AllowedConversations,
    pub continuation: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Offline,
    Timeout,
    Unsupported,
    AdapterError,
    LimitExceeded,
    InvalidProvenance,
    InvalidRequest,
    Denied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PartialReason {
    Budget,
    Truncation,
    Timeout,
    ProviderLimitation,
}

#[derive(Clone, Debug)]
pub enum SourcePage {
    Complete(Vec<Evidence>),
    Partial {
        reason: PartialReason,
        evidence: Vec<Evidence>,
        /// Known gaps, if the adapter can identify specific missing windows.
        missing: Vec<Window>,
        continuation: Option<String>,
    },
    Unavailable(Failure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SearchLimits {
    pub max_window_seconds: u64,
    pub max_page_size: u32,
    pub earliest_timestamp: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadReceipts {
    Silent,
    MayMarkRead,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    None,
    CredentialsOnly,
    CredentialsAndProtocolState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceCapabilities {
    /// Broad name search via Adapter::search_contacts, not exact ID lookup.
    pub contacts: bool,
    pub message_windows: Option<SearchLimits>,
    pub attachment_metadata: bool,
    pub read_receipts: ReadReceipts,
    pub required_session_state: SessionState,
}

/// Local indicator only, not a guarantee of query coverage or access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionStatus {
    Unknown,
    Connected,
    Offline,
    SignInRequired,
    LimitedHistory,
}

impl fmt::Display for ConnectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "Unbekannt",
            Self::Connected => "Verbunden",
            Self::Offline => "Offline",
            Self::SignInRequired => "Erneute Anmeldung erforderlich",
            Self::LimitedHistory => "Eingeschränkte Historie",
        })
    }
}

/// One adapter instance per account. Implementations must not substitute old
/// observations for current results. Contacts are queried separately from content.
/// Attachment support means metadata only, both by parent and on requested reads.
/// No byte transfer, reply execution, or other write hook is available.
pub trait Adapter {
    fn account(&self) -> &AccountRef;
    fn capabilities(&self) -> SourceCapabilities;

    /// Use only existing local session signals. Never probe the provider,
    /// inspect content or contacts, or schedule a refresh here.
    fn connection_status(&self) -> ConnectionStatus {
        ConnectionStatus::Unknown
    }

    fn search_contacts(&self, _name: &str) -> Result<Vec<Contact>, Failure> {
        Err(Failure::Unsupported)
    }

    fn read_messages(&self, _request: &SourceQuery<'_>) -> SourcePage {
        SourcePage::Unavailable(Failure::Unsupported)
    }

    fn attachment_metadata(
        &self,
        _parent: &MessageRef,
    ) -> Result<Vec<AttachmentMetadata>, Failure> {
        Err(Failure::Unsupported)
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Scope {
    CapabilitiesRead,
    PeopleRead,
    MessagesRead,
}

/// A grant proposal or an in-process snapshot issued by `Connector::set_grants`.
/// Editing a snapshot builds a proposal; it never changes the connector's grants.
/// Requests require the current issued snapshot, not independently built grant values.
#[derive(Clone)]
pub struct Grants {
    principal: String,
    values: Arc<GrantValues>,
}

#[derive(Clone, Default)]
struct GrantValues {
    accounts: BTreeMap<AccountRef, BTreeSet<Scope>>,
    // In authoritative state, each allocation also identifies the account's
    // message authorization generation. A cursor keeps its generation alive.
    conversations: BTreeMap<AccountRef, Arc<AllowedConversations>>,
}

impl Grants {
    pub fn new(principal: impl Into<String>) -> Self {
        Self {
            principal: principal.into(),
            values: Arc::new(GrantValues::default()),
        }
    }

    pub fn allow(&mut self, account: AccountRef, scopes: impl IntoIterator<Item = Scope>) {
        Arc::make_mut(&mut self.values)
            .accounts
            .entry(account)
            .or_default()
            .extend(scopes);
    }

    /// Adds one conversation without granting any account scopes. Invalid IDs are ignored.
    pub fn allow_conversation(&mut self, conversation: ConversationRef) {
        if !conversation.valid() {
            return;
        }
        let account = conversation.account.clone();
        let mut allowed = match self.values.conversations.get(&account).map(Arc::as_ref) {
            Some(AllowedConversations::All) => return,
            Some(AllowedConversations::Only(allowed)) if allowed.contains(&conversation) => return,
            Some(AllowedConversations::Only(allowed)) => allowed.clone(),
            None => BTreeSet::new(),
        };
        allowed.insert(conversation);
        Arc::make_mut(&mut self.values)
            .conversations
            .insert(account, Arc::new(AllowedConversations::Only(allowed)));
    }

    /// Adds account-wide conversation access, but no account scopes. Invalid IDs are ignored.
    pub fn allow_all_conversations(&mut self, account: AccountRef) {
        if account.valid()
            && self.values.conversations.get(&account).map(Arc::as_ref)
                != Some(&AllowedConversations::All)
        {
            Arc::make_mut(&mut self.values)
                .conversations
                .insert(account, Arc::new(AllowedConversations::All));
        }
    }

    /// Removes all conversation access for this account without changing its account scopes.
    pub fn clear_conversations(&mut self, account: &AccountRef) {
        if self.values.conversations.contains_key(account) {
            Arc::make_mut(&mut self.values)
                .conversations
                .remove(account);
        }
    }

    fn permits(&self, account: &AccountRef, required: &[Scope]) -> bool {
        !self.principal.is_empty()
            && (!required.contains(&Scope::MessagesRead)
                || self.values.conversations.contains_key(account))
            && self
                .values
                .accounts
                .get(account)
                .is_some_and(|held| required.iter().all(|scope| held.contains(scope)))
    }
}

const OPERATIONS: &[&str] = &[
    "capabilities.list",
    "people.search",
    "people.resolve",
    "people.link",
    "people.unlink",
    "context.get",
    "context.search",
    "context.timeline",
    "conversations.list",
    "messages.list",
    "messages.send",
    "messages.reply",
    "attachments.search",
    "attachments.download",
    "attachments.upload",
    "delivery.get",
    "events.list",
];

const DISCOVERY: &[Scope] = &[Scope::CapabilitiesRead];
const PEOPLE: &[Scope] = &[Scope::PeopleRead];
const MESSAGES: &[Scope] = &[Scope::MessagesRead];
const CONTEXT: &[Scope] = &[Scope::PeopleRead, Scope::MessagesRead];

fn required(operation: &str) -> Option<&'static [Scope]> {
    match operation {
        "capabilities.list" => Some(DISCOVERY),
        "people.search" | "people.resolve" => Some(PEOPLE),
        "context.get" => Some(CONTEXT),
        "attachments.search" => Some(MESSAGES),
        _ => None,
    }
}

fn supports(caps: SourceCapabilities, operation: &str) -> bool {
    let silent = caps.read_receipts == ReadReceipts::Silent;
    match operation {
        "capabilities.list" => true,
        "people.search" | "people.resolve" => caps.contacts,
        "context.get" => silent && caps.message_windows.is_some(),
        "attachments.search" => silent && caps.attachment_metadata,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    Supported,
    Unsupported,
    Denied,
}

impl Availability {
    fn from_support(supported: bool) -> Self {
        if supported {
            Self::Supported
        } else {
            Self::Unsupported
        }
    }
}

#[derive(Debug)]
pub struct Capabilities {
    pub operations: BTreeMap<&'static str, Availability>,
    pub search_limits: Option<SearchLimits>,
    pub read_receipts: Option<ReadReceipts>,
    pub required_session_state: SessionState,
}

#[derive(Debug)]
pub struct ContactSearch {
    pub candidates: Vec<Contact>,
    pub coverage: BTreeMap<AccountRef, Result<(), Failure>>,
}

pub enum Resolution {
    Unresolved,
    NeedsSelection(Contact),
    Ambiguous(Vec<Contact>),
    Resolved(ResolvedPerson),
}

/// An explicit selection for queries, not a persisted identity link or a grant.
pub struct ResolvedPerson {
    connector: Arc<()>,
    principal: String,
    identities: BTreeSet<IdentityRef>,
}

impl ResolvedPerson {
    pub fn identities(&self) -> &BTreeSet<IdentityRef> {
        &self.identities
    }
}

const CURSOR_LIFETIME: Duration = Duration::from_secs(300);

/// An opaque in-process cursor. Transport encoding and token issuance are not
/// part of this contract. A resume queries only the original account and requires
/// the same account authorization generation, not just equal grant values.
#[derive(Clone)]
pub struct Continuation {
    connector: Arc<()>,
    principal: String,
    account: AccountRef,
    authors: BTreeSet<IdentityRef>,
    query: Query,
    allowed_conversations: Arc<AllowedConversations>,
    inline_metadata: bool,
    provider: String,
    issued: Instant,
}

impl fmt::Debug for Continuation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Continuation(..)")
    }
}

#[derive(Debug)]
pub enum Coverage {
    Complete,
    Partial {
        reason: PartialReason,
        missing: Vec<Window>,
        continuation: Option<Box<Continuation>>,
    },
    Unavailable(Failure),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InlineMetadata {
    NotRequested,
    Requested,
    Unsupported,
}

#[derive(Debug)]
pub struct SourceReport {
    pub coverage: Coverage,
    pub inline_metadata: InlineMetadata,
}

#[derive(Debug, Default)]
pub struct ContextResult {
    pub evidence: Vec<Evidence>,
    pub sources: BTreeMap<AccountRef, SourceReport>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    Denied,
    InvalidQuery,
    InvalidContinuation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationError {
    InvalidAccount,
    DuplicateAccount,
}

/// The same facade is used in-process by any frontend. It starts with no grants
/// and retains only adapter registrations and current authorization, not observations
/// or provider cursors.
pub struct Connector<'a> {
    adapters: BTreeMap<AccountRef, &'a dyn Adapter>,
    current_grants: BTreeMap<String, Grants>,
    instance: Arc<()>,
}

impl<'a> Connector<'a> {
    pub fn new(
        adapters: impl IntoIterator<Item = &'a dyn Adapter>,
    ) -> Result<Self, RegistrationError> {
        let mut registry = BTreeMap::new();
        for adapter in adapters {
            let account = adapter.account();
            if !account.valid() {
                return Err(RegistrationError::InvalidAccount);
            }
            if registry.insert(account.clone(), adapter).is_some() {
                return Err(RegistrationError::DuplicateAccount);
            }
        }
        Ok(Self {
            adapters: registry,
            current_grants: BTreeMap::new(),
            instance: Arc::new(()),
        })
    }

    /// Trusted setup/update only. Frontends must not expose this as a request
    /// operation. Replaces all grants for this principal (empty revokes all) and
    /// issues a fresh request snapshot. Unchanged accounts keep their cursor
    /// generation; changed accounts never inherit generations from the proposal.
    pub fn set_grants(&mut self, proposal: &Grants) -> Grants {
        let previous = self.current_grants.get(&proposal.principal);
        let mut values = GrantValues {
            accounts: proposal.values.accounts.clone(),
            conversations: BTreeMap::new(),
        };
        for (account, allowed) in &proposal.values.conversations {
            let unchanged = previous.and_then(|prior| {
                let held = prior.values.conversations.get(account)?;
                (prior.values.accounts.get(account) == values.accounts.get(account)
                    && held.as_ref() == allowed.as_ref())
                .then_some(held)
            });
            let generation = unchanged
                .cloned()
                .unwrap_or_else(|| Arc::new(allowed.as_ref().clone()));
            values.conversations.insert(account.clone(), generation);
        }
        let current = Grants {
            principal: proposal.principal.clone(),
            values: Arc::new(values),
        };
        self.current_grants
            .insert(current.principal.clone(), current.clone());
        current
    }

    fn current_grants(&self, snapshot: &Grants) -> Option<&Grants> {
        self.current_grants
            .get(&snapshot.principal)
            .filter(|current| Arc::ptr_eq(&current.values, &snapshot.values))
    }

    fn adapter_for(
        &self,
        grants: &Grants,
        account: &AccountRef,
        scopes: &[Scope],
    ) -> Option<&'a dyn Adapter> {
        if !grants.permits(account, scopes) {
            return None;
        }
        self.adapters.get(account).copied()
    }

    /// Out-of-contract operations (including writes and streams) are rejected
    /// before inspecting any account or calling an adapter.
    pub fn operation(&self, grants: &Grants, account: &AccountRef, name: &str) -> Availability {
        let Some(scopes) = required(name) else {
            return Availability::Unsupported;
        };
        let Some(adapter) = self
            .current_grants(grants)
            .and_then(|current| self.adapter_for(current, account, scopes))
        else {
            return Availability::Denied;
        };
        Availability::from_support(supports(adapter.capabilities(), name))
    }

    /// On-demand local display. Hide missing and unauthorized accounts alike.
    pub fn connection_status(
        &self,
        grants: &Grants,
        account: &AccountRef,
    ) -> Option<ConnectionStatus> {
        let current = self.current_grants(grants)?;
        let adapter = self.adapter_for(current, account, DISCOVERY)?;
        Some(adapter.connection_status())
    }

    pub fn capabilities(&self, grants: &Grants) -> BTreeMap<AccountRef, Capabilities> {
        let mut catalog = BTreeMap::new();
        let Some(grants) = self.current_grants(grants) else {
            return catalog;
        };
        for (account, adapter) in &self.adapters {
            if !grants.permits(account, DISCOVERY) {
                continue;
            }
            let caps = adapter.capabilities();
            let operations = OPERATIONS
                .iter()
                .map(|&name| {
                    let status = match required(name) {
                        None => Availability::Unsupported,
                        Some(scopes) if !grants.permits(account, scopes) => Availability::Denied,
                        Some(_) => Availability::from_support(supports(caps, name)),
                    };
                    (name, status)
                })
                .collect();
            let search_limits = if grants.permits(account, CONTEXT) {
                caps.message_windows
            } else {
                None
            };
            let read_receipts = grants
                .permits(account, MESSAGES)
                .then_some(caps.read_receipts);
            let report = Capabilities {
                operations,
                search_limits,
                read_receipts,
                required_session_state: caps.required_session_state,
            };
            catalog.insert(account.clone(), report);
        }
        catalog
    }

    pub fn search_people(&self, grants: &Grants, name: &str) -> ContactSearch {
        let mut result = ContactSearch {
            candidates: Vec::new(),
            coverage: BTreeMap::new(),
        };
        let Some(grants) = self.current_grants(grants) else {
            return result;
        };
        for (account, adapter) in &self.adapters {
            if !grants.permits(account, PEOPLE) {
                continue;
            }
            let found = if adapter.capabilities().contacts {
                adapter.search_contacts(name)
            } else {
                Err(Failure::Unsupported)
            };
            let status = match found {
                Ok(items) if valid_contacts(account, &items) => {
                    result.candidates.extend(items);
                    Ok(())
                }
                Ok(_) => Err(Failure::InvalidProvenance),
                Err(error) => Err(error),
            };
            result.coverage.insert(account.clone(), status);
        }
        result
            .candidates
            .sort_by(|a, b| a.identity.cmp(&b.identity));
        result
    }

    /// The caller must supply stable IDs from a trusted confirmation, even for
    /// one contact. Combining identities requires confirmation of every ID;
    /// matching names yield candidates, never a selection or an identity link.
    pub fn resolve(
        &self,
        grants: &Grants,
        name: &str,
        confirmed_selection: &[IdentityRef],
    ) -> Resolution {
        let mut candidates = self.search_people(grants, name).candidates;
        if confirmed_selection.is_empty() {
            return match candidates.len() {
                0 => Resolution::Unresolved,
                1 => Resolution::NeedsSelection(candidates.remove(0)),
                _ => Resolution::Ambiguous(candidates),
            };
        }
        let available: BTreeSet<_> = candidates.into_iter().map(|item| item.identity).collect();
        let identities: BTreeSet<_> = confirmed_selection.iter().cloned().collect();
        if !identities.is_subset(&available) {
            return Resolution::Unresolved;
        }
        Resolution::Resolved(ResolvedPerson {
            connector: self.instance.clone(),
            principal: grants.principal.clone(),
            identities,
        })
    }

    /// Coverage is per authorized account among the explicitly selected IDs.
    /// A narrower conversation, if specified, is checked before any fan-out.
    pub fn context(
        &self,
        grants: &Grants,
        person: &ResolvedPerson,
        query: &Query,
        continuation: Option<&Continuation>,
    ) -> Result<ContextResult, RequestError> {
        if !Arc::ptr_eq(&self.instance, &person.connector) || person.principal != grants.principal {
            return Err(RequestError::Denied);
        }
        let grants = self
            .current_grants(grants)
            .ok_or(if continuation.is_some() {
                RequestError::InvalidContinuation
            } else {
                RequestError::Denied
            })?;
        let conversation = query.conversation.as_ref();
        if !query.window.valid()
            || query.page_size == 0
            || conversation.is_some_and(|item| !item.valid())
        {
            return Err(RequestError::InvalidQuery);
        }
        let mut selected = BTreeMap::<AccountRef, BTreeSet<IdentityRef>>::new();
        for identity in &person.identities {
            let account = &identity.account;
            if grants.permits(account, CONTEXT)
                && conversation.is_none_or(|item| {
                    &item.account == account && grants.values.conversations[account].contains(item)
                })
            {
                selected
                    .entry(account.clone())
                    .or_default()
                    .insert(identity.clone());
            }
        }
        if let Some(cursor) = continuation {
            if !Arc::ptr_eq(&self.instance, &cursor.connector)
                || cursor.principal != grants.principal
                || cursor.query != *query
                || cursor.issued.elapsed() >= CURSOR_LIFETIME
                || selected.get(&cursor.account) != Some(&cursor.authors)
                || !grants
                    .values
                    .conversations
                    .get(&cursor.account)
                    .is_some_and(|grant| Arc::ptr_eq(grant, &cursor.allowed_conversations))
            {
                return Err(RequestError::InvalidContinuation);
            }
            selected.retain(|account, _| account == &cursor.account);
        }
        if selected.is_empty() {
            return Err(RequestError::Denied);
        }
        let mut result = ContextResult::default();
        for (account, authors) in selected {
            let allowed_conversations = &grants.values.conversations[&account];
            let adapter = self.adapters[&account];
            let caps = adapter.capabilities();
            let inline_metadata = match query.attachment_metadata {
                false => InlineMetadata::NotRequested,
                true if supports(caps, "attachments.search") => InlineMetadata::Requested,
                true => InlineMetadata::Unsupported,
            };
            let effective = Query {
                attachment_metadata: inline_metadata == InlineMetadata::Requested,
                ..query.clone()
            };
            if continuation
                .is_some_and(|cursor| cursor.inline_metadata != effective.attachment_metadata)
            {
                return Err(RequestError::InvalidContinuation);
            }
            let request = SourceQuery {
                authors: &authors,
                query: &effective,
                allowed_conversations: allowed_conversations.as_ref(),
                continuation: continuation.map(|cursor| cursor.provider.as_str()),
            };
            let coverage = match checked_page(adapter, &account, caps, &request) {
                SourcePage::Complete(items) => {
                    result.evidence.extend(items);
                    Coverage::Complete
                }
                SourcePage::Partial {
                    reason,
                    evidence,
                    missing,
                    continuation,
                } => {
                    result.evidence.extend(evidence);
                    let continuation = continuation.map(|provider| {
                        Box::new(Continuation {
                            connector: self.instance.clone(),
                            principal: grants.principal.clone(),
                            account: account.clone(),
                            authors,
                            query: query.clone(),
                            allowed_conversations: Arc::clone(allowed_conversations),
                            inline_metadata: effective.attachment_metadata,
                            provider,
                            issued: Instant::now(),
                        })
                    });
                    Coverage::Partial {
                        reason,
                        missing,
                        continuation,
                    }
                }
                SourcePage::Unavailable(error) => Coverage::Unavailable(error),
            };
            let report = SourceReport {
                coverage,
                inline_metadata,
            };
            result.sources.insert(account, report);
        }
        result
            .evidence
            .sort_by(|a, b| (a.timestamp, &a.message).cmp(&(b.timestamp, &b.message)));
        Ok(result)
    }

    /// Metadata lookup requires a grant for the exact parent's conversation.
    pub fn attachment_metadata(
        &self,
        grants: &Grants,
        parent: &MessageRef,
    ) -> Result<Vec<AttachmentMetadata>, Failure> {
        let grants = self.current_grants(grants).ok_or(Failure::Denied)?;
        let account = &parent.conversation.account;
        let adapter = self
            .adapter_for(grants, account, MESSAGES)
            .ok_or(Failure::Denied)?;
        if !parent.valid() {
            return Err(Failure::InvalidRequest);
        }
        if !grants.values.conversations[account].contains(&parent.conversation) {
            return Err(Failure::Denied);
        }
        if !supports(adapter.capabilities(), "attachments.search") {
            return Err(Failure::Unsupported);
        }
        let items = adapter.attachment_metadata(parent)?;
        if !valid_metadata(parent, &items) {
            return Err(Failure::InvalidProvenance);
        }
        Ok(items)
    }
}

fn valid_contacts(account: &AccountRef, items: &[Contact]) -> bool {
    let mut ids = BTreeSet::new();
    items.iter().all(|item| {
        item.identity.valid() && &item.identity.account == account && ids.insert(&item.identity)
    })
}

fn valid_metadata(parent: &MessageRef, items: &[AttachmentMetadata]) -> bool {
    let mut ids = BTreeSet::new();
    items.iter().all(|item| {
        item.reference.valid() && &item.reference.message == parent && ids.insert(&item.reference)
    })
}

fn valid_evidence(item: &Evidence, account: &AccountRef, request: &SourceQuery<'_>) -> bool {
    let query = request.query;
    let conversation = &item.message.conversation;
    item.message.valid()
        && &conversation.account == account
        && &item.author.account == account
        && request.authors.contains(&item.author)
        && request.allowed_conversations.contains(conversation)
        && query
            .conversation
            .as_ref()
            .is_none_or(|id| id == conversation)
        && query.window.contains(item.timestamp)
        && item.direction == Direction::Incoming
        && (query.include_groups || item.kind == ConversationKind::Direct)
        && (query.attachment_metadata || item.attachments.is_empty())
        && valid_metadata(&item.message, &item.attachments)
}

fn checked_page(
    adapter: &dyn Adapter,
    account: &AccountRef,
    caps: SourceCapabilities,
    request: &SourceQuery<'_>,
) -> SourcePage {
    let Some(limits) = caps.message_windows else {
        return SourcePage::Unavailable(Failure::Unsupported);
    };
    if caps.read_receipts != ReadReceipts::Silent {
        return SourcePage::Unavailable(Failure::Unsupported);
    }
    let query = request.query;
    if query.page_size > limits.max_page_size
        || query.window.end.abs_diff(query.window.start) > limits.max_window_seconds
        || limits
            .earliest_timestamp
            .is_some_and(|earliest| query.window.start < earliest)
    {
        return SourcePage::Unavailable(Failure::LimitExceeded);
    }
    let mut page = adapter.read_messages(request);
    let items = match &mut page {
        SourcePage::Complete(items) => items,
        SourcePage::Partial {
            evidence,
            missing,
            continuation,
            ..
        } => {
            if missing.iter().any(|range| !query.window.encloses(*range))
                || continuation.as_ref().is_some_and(String::is_empty)
            {
                return SourcePage::Unavailable(Failure::InvalidProvenance);
            }
            evidence
        }
        SourcePage::Unavailable(_) => return page,
    };
    if items.len() > query.page_size as usize
        || items
            .iter()
            .any(|item| !valid_evidence(item, account, request))
    {
        return SourcePage::Unavailable(Failure::InvalidProvenance);
    }
    items.sort_by(|a, b| a.message.cmp(&b.message));
    if items
        .windows(2)
        .any(|pair| pair[0].message == pair[1].message && pair[0] != pair[1])
    {
        return SourcePage::Unavailable(Failure::InvalidProvenance);
    }
    items.dedup_by(|a, b| a.message == b.message);
    page
}
