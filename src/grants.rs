//! Synchronous authorization and trusted connector enforcement for attachment metadata.
//! The server supplies the authenticated agent identity separately from request
//! data. Policy updates and human decisions are trusted server calls, never
//! agent operations. A returned decision is not a credential for later use.

pub mod events;

use crate::{
    AccountRef, AllowedConversations, AttachmentRef, ConversationRef, IdentityRef, MessageRef,
    ThreadRef,
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct TrustedPrincipal(String);

impl TrustedPrincipal {
    /// Accepts a canonical server-side identity after authentication. This
    /// constructor does not authenticate and must not receive a request field.
    pub fn from_authenticated_agent(id: impl Into<String>) -> Option<Self> {
        let id = id.into();
        (!id.is_empty()).then_some(Self(id))
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Read,
    Send,
    Download,
    Upload,
    EventsRead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Read,
    Send,
    Reply,
    Download,
    Upload,
    HumanSendDecision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Allow,
    Deny,
}

/// The whole audit record. The authority does not keep a log.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Audit {
    pub operation: Operation,
    pub disposition: Disposition,
}

impl Audit {
    fn new(operation: Operation, allowed: bool) -> Self {
        Self {
            operation,
            disposition: if allowed {
                Disposition::Allow
            } else {
                Disposition::Deny
            },
        }
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub enum SendTarget {
    Conversation(ConversationRef),
    Thread(ThreadRef),
    Reply(MessageRef),
}

impl SendTarget {
    fn conversation(&self) -> &ConversationRef {
        match self {
            Self::Conversation(conversation) => conversation,
            Self::Thread(thread) => &thread.conversation,
            Self::Reply(message) => &message.conversation,
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::Conversation(conversation) => valid_conversation(conversation),
            Self::Thread(thread) => {
                valid_conversation(&thread.conversation) && !thread.id.is_empty()
            }
            Self::Reply(message) => valid_message(message),
        }
    }
}

/// Synthetic, explicit version numbers. No file data or path is accepted.
pub type FileVersion = NonZeroU64;

#[derive(Clone, Eq, PartialEq)]
pub struct DownloadVersion {
    pub attachment: AttachmentRef,
    pub version: FileVersion,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct UploadRef {
    pub target: SendTarget,
    pub id: String,
}

#[derive(Clone, Eq, PartialEq)]
pub struct UploadVersion {
    pub upload: UploadRef,
    pub version: FileVersion,
}

#[derive(Clone, Eq, PartialEq)]
pub struct SendRequest {
    pub account: AccountRef,
    pub sender: IdentityRef,
    pub recipients: Vec<IdentityRef>,
    pub subject: Option<String>,
    pub body: String,
    pub target: SendTarget,
    pub attachments: Vec<UploadVersion>,
}

/// A trusted replacement policy for one agent. A conversation grant covers
/// one action on its owning account; a file version entry grants no action.
#[derive(Clone, Default)]
pub struct Rights {
    scopes: BTreeMap<AccountRef, BTreeMap<Action, AllowedConversations>>,
    senders: BTreeSet<IdentityRef>,
    downloads: BTreeMap<AttachmentRef, FileVersion>,
    uploads: BTreeMap<UploadRef, FileVersion>,
}

impl Rights {
    pub fn allow_conversation(&mut self, action: Action, conversation: ConversationRef) -> bool {
        if !valid_conversation(&conversation) {
            return false;
        }
        let scope = self
            .scopes
            .entry(conversation.account.clone())
            .or_default()
            .entry(action)
            .or_insert_with(|| AllowedConversations::Only(BTreeSet::new()));
        if let AllowedConversations::Only(allowed) = scope {
            allowed.insert(conversation);
        }
        true
    }

    pub fn allow_account_wide(&mut self, action: Action, account: AccountRef) -> bool {
        if !valid_account(&account) {
            return false;
        }
        self.scopes
            .entry(account)
            .or_default()
            .insert(action, AllowedConversations::All);
        true
    }

    pub fn allow_sender(&mut self, sender: IdentityRef) -> bool {
        if !valid_account(&sender.account) || sender.id.is_empty() {
            return false;
        }
        self.senders.insert(sender);
        true
    }

    pub fn set_download_version(&mut self, file: DownloadVersion) -> bool {
        if !valid_message(&file.attachment.message) || file.attachment.id.is_empty() {
            return false;
        }
        self.downloads.insert(file.attachment, file.version);
        true
    }

    pub fn set_upload_version(&mut self, file: UploadVersion) -> bool {
        if !file.upload.target.valid() || file.upload.id.is_empty() {
            return false;
        }
        self.uploads.insert(file.upload, file.version);
        true
    }

    fn permits(
        &self,
        action: Action,
        account: &AccountRef,
        conversation: &ConversationRef,
    ) -> bool {
        valid_conversation(conversation)
            && &conversation.account == account
            && match self
                .scopes
                .get(account)
                .and_then(|scopes| scopes.get(&action))
            {
                Some(AllowedConversations::All) => true,
                Some(AllowedConversations::Only(allowed)) => allowed.contains(conversation),
                None => false,
            }
    }

    fn can_upload(&self, account: &AccountRef, target: &SendTarget, file: &UploadVersion) -> bool {
        target.valid()
            && &file.upload.target == target
            && self.permits(Action::Upload, account, target.conversation())
            && self.uploads.get(&file.upload) == Some(&file.version)
    }

    fn can_send(&self, request: &SendRequest) -> bool {
        let account = &request.account;
        let conversation = request.target.conversation();
        let reply = matches!(&request.target, SendTarget::Reply(_));
        let mut recipients = BTreeSet::new();
        let mut files = BTreeSet::new();
        request.target.valid()
            && self.permits(Action::Send, account, conversation)
            && (!reply || self.permits(Action::Read, account, conversation))
            && &request.sender.account == account
            && self.senders.contains(&request.sender)
            && !request.recipients.is_empty()
            && request.recipients.iter().all(|recipient| {
                &recipient.account == account
                    && !recipient.id.is_empty()
                    && recipients.insert(recipient)
            })
            && request.attachments.iter().all(|file| {
                files.insert(&file.upload) && self.can_upload(account, &request.target, file)
            })
    }
}

fn valid_account(account: &AccountRef) -> bool {
    !account.source.0.is_empty() && !account.id.is_empty()
}

fn valid_conversation(conversation: &ConversationRef) -> bool {
    valid_account(&conversation.account) && !conversation.id.is_empty()
}

fn valid_message(message: &MessageRef) -> bool {
    valid_conversation(&message.conversation)
        && !message.id.is_empty()
        && message.thread.as_ref().is_none_or(|thread| {
            !thread.id.is_empty() && thread.conversation == message.conversation
        })
}

pub enum HumanSendDecision<'a> {
    /// The trusted confirmation surface approved these exact inputs, including
    /// recipient order, subject, body, destination and ordered file versions.
    Approve(&'a SendRequest),
    Refuse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateError {
    EpochExhausted,
}

struct Approval {
    epoch: u64,
    request: SendRequest,
}

#[derive(Default)]
struct AgentPolicy {
    epoch: u64,
    rights: Rights,
    pending: Option<Approval>,
    events: BTreeMap<ConversationRef, events::Active>,
}

#[derive(Default)]
pub struct Authority {
    agents: BTreeMap<TrustedPrincipal, AgentPolicy>,
}

impl Authority {
    /// Trusted update only. Even equivalent replacements invalidate approval
    /// and event activations. Exhaustion fails closed, without epoch reuse.
    pub fn replace_rights(
        &mut self,
        agent: &TrustedPrincipal,
        rights: Rights,
    ) -> Result<(), UpdateError> {
        let policy = self.agents.entry(agent.clone()).or_default();
        policy.pending = None;
        policy.events.clear();
        let Some(epoch) = policy.epoch.checked_add(1) else {
            policy.rights = Rights::default();
            return Err(UpdateError::EpochExhausted);
        };
        policy.epoch = epoch;
        policy.rights = rights;
        Ok(())
    }

    /// Opens require an explicit account and conversation even under a broad grant.
    pub fn check_read(
        &self,
        agent: &TrustedPrincipal,
        account: &AccountRef,
        conversation: &ConversationRef,
    ) -> Audit {
        Audit::new(
            Operation::Read,
            self.agents
                .get(agent)
                .is_some_and(|policy| policy.rights.permits(Action::Read, account, conversation)),
        )
    }

    pub fn check_download(
        &self,
        agent: &TrustedPrincipal,
        account: &AccountRef,
        parent: &MessageRef,
        file: &DownloadVersion,
    ) -> Audit {
        Audit::new(
            Operation::Download,
            self.agents.get(agent).is_some_and(|policy| {
                valid_message(parent)
                    && &file.attachment.message == parent
                    && policy
                        .rights
                        .permits(Action::Read, account, &parent.conversation)
                    && policy
                        .rights
                        .permits(Action::Download, account, &parent.conversation)
                    && policy.rights.downloads.get(&file.attachment) == Some(&file.version)
            }),
        )
    }

    pub fn check_upload(
        &self,
        agent: &TrustedPrincipal,
        account: &AccountRef,
        target: &SendTarget,
        file: &UploadVersion,
    ) -> Audit {
        Audit::new(
            Operation::Upload,
            self.agents
                .get(agent)
                .is_some_and(|policy| policy.rights.can_upload(account, target, file)),
        )
    }

    /// Trusted human decision only. One pending request per agent, with no
    /// history. Refuse also cancels an abandoned synchronous attempt.
    pub fn record_human_decision(
        &mut self,
        agent: &TrustedPrincipal,
        decision: HumanSendDecision<'_>,
    ) -> Audit {
        let allowed = self.agents.get_mut(agent).is_some_and(|policy| {
            policy.pending = None;
            if let HumanSendDecision::Approve(request) = decision
                && policy.rights.can_send(request)
            {
                policy.pending = Some(Approval {
                    epoch: policy.epoch,
                    request: request.clone(),
                });
                return true;
            }
            false
        });
        Audit::new(Operation::HumanSendDecision, allowed)
    }

    /// Consume on the agent's next attempt, including a mismatch or denial.
    /// Compare exact inputs, then recheck the current epoch and all current
    /// rights in the same exclusive call. No send or provider work follows here.
    pub fn authorize_send(&mut self, agent: &TrustedPrincipal, request: &SendRequest) -> Audit {
        let operation = if matches!(&request.target, SendTarget::Reply(_)) {
            Operation::Reply
        } else {
            Operation::Send
        };
        let allowed = self.agents.get_mut(agent).is_some_and(|policy| {
            policy.pending.take().is_some_and(|approved| {
                &approved.request == request
                    && approved.epoch == policy.epoch
                    && policy.rights.can_send(request)
            })
        });
        Audit::new(operation, allowed)
    }
}

use crate::{Adapter, AttachmentMetadata, Connector, Failure, Grants, RegistrationError, Scope};

/// Server-owned authorization and connector state. Only trusted policy
/// replacement can install a connector snapshot.
pub struct MetadataServer<'a> {
    authority: Authority,
    connector: Connector<'a>,
    snapshots: BTreeMap<TrustedPrincipal, Grants>,
}

impl<'a> MetadataServer<'a> {
    pub fn new(
        adapters: impl IntoIterator<Item = &'a dyn Adapter>,
    ) -> Result<Self, RegistrationError> {
        Ok(Self {
            authority: Authority::default(),
            connector: Connector::new(adapters)?,
            snapshots: BTreeMap::new(),
        })
    }

    /// Trusted replacement only. Install the projection of the committed
    /// policy under the same exclusive borrow, including revocation on error.
    pub fn replace_rights(
        &mut self,
        agent: &TrustedPrincipal,
        rights: Rights,
    ) -> Result<(), UpdateError> {
        let result = self.authority.replace_rights(agent, rights);
        let mut proposal = Grants::new(agent.0.clone());
        if result.is_ok()
            && let Some(policy) = self.authority.agents.get(agent)
        {
            for (account, actions) in &policy.rights.scopes {
                let Some(read) = actions.get(&Action::Read) else {
                    continue;
                };
                proposal.allow(account.clone(), [Scope::MessagesRead]);
                match read {
                    AllowedConversations::Only(conversations) => {
                        for conversation in conversations {
                            proposal.allow_conversation(conversation.clone());
                        }
                    }
                    AllowedConversations::All => {
                        proposal.allow_all_conversations(account.clone());
                    }
                }
            }
        }
        let snapshot = self.connector.set_grants(&proposal);
        self.snapshots.insert(agent.clone(), snapshot);
        result
    }

    /// The server supplies the authenticated principal, never request grants.
    /// Reject invalid parents and missing current rights before adapter work.
    pub fn attachment_metadata(
        &self,
        agent: &TrustedPrincipal,
        parent: &MessageRef,
    ) -> Result<Vec<AttachmentMetadata>, Failure> {
        let conversation = &parent.conversation;
        if !valid_message(parent)
            || self
                .authority
                .check_read(agent, &conversation.account, conversation)
                .disposition
                != Disposition::Allow
        {
            return Err(Failure::Denied);
        }
        let snapshot = self.snapshots.get(agent).ok_or(Failure::Denied)?;
        self.connector.attachment_metadata(snapshot, parent)
    }
}
