//! Synthetic Google Chat observations. No transport, credentials or persistence.
//! Fixture construction and provider-state changes are trusted test operations.

use std::cell::Cell;
use std::collections::BTreeMap;
use threadr_adapter_contract::grants::{
    Authority, Disposition, DownloadVersion, FileVersion, SendRequest, SendTarget, TrustedPrincipal,
};
use threadr_adapter_contract::{
    AccountRef, Adapter, AllowedConversations, AttachmentMetadata, AttachmentRef, Contact,
    ConversationKind, ConversationRef, Direction, Evidence, Failure, IdentityRef, MessageRef,
    PartialReason, ReadReceipts, SearchLimits, SessionState, SourceCapabilities, SourcePage,
    SourceQuery, Window,
};

const LIMITS: SearchLimits = SearchLimits {
    max_window_seconds: 31 * 86_400,
    max_page_size: 50,
    earliest_timestamp: None,
};

/// The origin and version come from the provider fixture, never a request or filename.
pub enum File {
    ChatUpload {
        filename: String,
        media_type: String,
        size_bytes: u64,
        version: FileVersion,
    },
    DriveReference {
        label: String,
    },
}

pub struct Post {
    pub author: IdentityRef,
    pub timestamp: i64,
    pub direction: Direction,
    pub excerpt: String,
    pub files: BTreeMap<String, File>,
}

impl Post {
    fn metadata(&self, parent: &MessageRef) -> Vec<AttachmentMetadata> {
        self.files
            .iter()
            .map(|(id, file)| {
                let (filename, media_type, size_bytes) = match file {
                    File::ChatUpload {
                        filename,
                        media_type,
                        size_bytes,
                        ..
                    } => (
                        filename.clone(),
                        Some(media_type.clone()),
                        Some(*size_bytes),
                    ),
                    File::DriveReference { label } => (label.clone(), None, None),
                };
                AttachmentMetadata {
                    reference: AttachmentRef {
                        message: parent.clone(),
                        id: id.clone(),
                    },
                    filename,
                    media_type,
                    size_bytes,
                }
            })
            .collect()
    }
}

/// Each partition has its own membership, history and synthetic read counter.
pub struct Space {
    pub kind: ConversationKind,
    pub member: Cell<bool>,
    pub missing: Vec<Window>,
    pub provider_limited: bool,
    pub posts: BTreeMap<MessageRef, Post>,
    pub opens: Cell<usize>,
}

impl Space {
    fn open(&self) -> &BTreeMap<MessageRef, Post> {
        self.opens.set(self.opens.get() + 1);
        &self.posts
    }

    fn visible(&self, timestamp: i64) -> bool {
        !self
            .missing
            .iter()
            .any(|gap| gap.start <= timestamp && timestamp < gap.end)
    }
}

/// One trusted, immutable content fixture per account. Only access can change in place.
pub struct GoogleChat {
    pub account: AccountRef,
    pub authorized: Cell<bool>,
    pub directory: BTreeMap<String, String>,
    pub spaces: BTreeMap<ConversationRef, Space>,
}

fn cursor(token: &str) -> Option<(i64, usize)> {
    let (time, ordinal) = token.split_once(':')?;
    Some((time.parse().ok()?, ordinal.parse().ok()?))
}

impl GoogleChat {
    fn active(&self) -> Result<(), Failure> {
        self.authorized.get().then_some(()).ok_or(Failure::Denied)
    }

    fn space(&self, id: &ConversationRef) -> Result<&Space, Failure> {
        if id.account != self.account {
            return Err(Failure::Denied);
        }
        self.spaces.get(id).ok_or(Failure::Denied)
    }

    fn current_parent(&self, parent: &MessageRef) -> Result<&Post, Failure> {
        self.active()?;
        let space = self.space(&parent.conversation)?;
        if !space.member.get() {
            return Err(Failure::Denied);
        }
        space
            .open()
            .get(parent)
            .filter(|post| space.visible(post.timestamp))
            .ok_or(Failure::Denied)
    }

    fn page(&self, request: &SourceQuery<'_>) -> Result<SourcePage, Failure> {
        self.active()?;
        let query = request.query;
        let window = query.window;
        if request.authors.is_empty()
            || request.authors.iter().any(|id| id.account != self.account)
            || window.start >= window.end
            || query.page_size == 0
        {
            return Err(Failure::InvalidRequest);
        }
        if query.page_size > LIMITS.max_page_size
            || window.start.abs_diff(window.end) > LIMITS.max_window_seconds
        {
            return Err(Failure::LimitExceeded);
        }
        let after = match request.continuation {
            Some(token) => Some(cursor(token).ok_or(Failure::InvalidRequest)?),
            None => None,
        };

        // Plan from authorized partition keys, not a scan of all message bodies.
        let ids: Vec<_> = match (&query.conversation, request.allowed_conversations) {
            (Some(id), AllowedConversations::Only(set)) if !set.contains(id) => {
                return Err(Failure::Denied);
            }
            (Some(id), _) => vec![id],
            (None, AllowedConversations::Only(set)) => set.iter().collect(),
            (None, AllowedConversations::All) => self.spaces.keys().collect(),
        };
        let mut plan = Vec::new();
        let mut missing = Vec::new();
        let mut limited = false;
        for id in ids {
            let space = self.space(id)?;
            if space.kind == ConversationKind::Group && !query.include_groups {
                continue;
            }
            if !space.member.get() {
                return Err(Failure::Denied);
            }
            limited |= space.provider_limited;
            for gap in &space.missing {
                let start = gap.start.max(window.start);
                let end = gap.end.min(window.end);
                if start < end {
                    missing.push(Window { start, end });
                }
            }
            plan.push((id, space));
        }
        missing.sort_unstable_by_key(|gap| (gap.start, gap.end));
        missing.dedup();

        // Ordered fixture keys give a stable tie-breaker. Keep only one page of
        // references and materialize excerpts and requested metadata afterwards.
        let rows = plan.into_iter().flat_map(|(id, space)| {
            space
                .open()
                .iter()
                .map(move |(message, post)| (id, space, message, post))
        });
        let mut page = BTreeMap::new();
        let mut more = false;
        for (ordinal, (id, space, message, post)) in rows.enumerate() {
            if &message.conversation != id || post.author.account != self.account {
                return Err(Failure::InvalidProvenance);
            }
            let key = (post.timestamp, ordinal);
            if after.is_some_and(|last| key <= last)
                || post.timestamp < window.start
                || post.timestamp >= window.end
                || post.direction != Direction::Incoming
                || !request.authors.contains(&post.author)
                || !space.visible(post.timestamp)
            {
                continue;
            }
            page.insert(key, (space.kind, message, post));
            if page.len() > query.page_size as usize {
                page.pop_last();
                more = true;
            }
        }
        let continuation = page
            .last_key_value()
            .and_then(|(&(time, ordinal), _)| more.then(|| format!("{time}:{ordinal}")));
        let evidence = page
            .into_values()
            .map(|(kind, message, post)| Evidence {
                message: message.clone(),
                author: post.author.clone(),
                timestamp: post.timestamp,
                kind,
                direction: post.direction,
                excerpt: post.excerpt.clone(),
                attachments: if query.attachment_metadata {
                    post.metadata(message)
                } else {
                    Vec::new()
                },
            })
            .collect();
        if more || limited || !missing.is_empty() {
            Ok(SourcePage::Partial {
                reason: if more {
                    PartialReason::Truncation
                } else {
                    PartialReason::ProviderLimitation
                },
                evidence,
                missing,
                continuation,
            })
        } else {
            Ok(SourcePage::Complete(evidence))
        }
    }

    /// Independent trusted-policy probe, not a download operation or reusable permit.
    pub fn check_download(
        &self,
        authority: &Authority,
        agent: &TrustedPrincipal,
        parent: &MessageRef,
        file: &DownloadVersion,
    ) -> Result<(), Failure> {
        let audit = authority.check_download(agent, &self.account, parent, file);
        if audit.disposition != Disposition::Allow {
            return Err(Failure::Denied);
        }
        match self.current_parent(parent)?.files.get(&file.attachment.id) {
            Some(File::ChatUpload { version, .. }) if *version == file.version => Ok(()),
            _ => Err(Failure::Denied),
        }
    }

    /// `original` is the trusted selection from evidence, not the proposed target.
    /// Consume the next attempt even on mismatch. There is no dispatch or fallback.
    pub fn check_reply(
        &self,
        authority: &mut Authority,
        agent: &TrustedPrincipal,
        original: &MessageRef,
        request: &SendRequest,
    ) -> Result<(), Failure> {
        let audit = authority.authorize_send(agent, request);
        if audit.disposition != Disposition::Allow
            || request.account != self.account
            || original.thread.is_none()
            || !matches!(&request.target, SendTarget::Reply(target) if target == original)
            || request.subject.is_some()
            || !request.attachments.is_empty()
        {
            return Err(Failure::Denied);
        }
        self.current_parent(original).map(|_| ())
    }
}

impl Adapter for GoogleChat {
    fn account(&self) -> &AccountRef {
        &self.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        SourceCapabilities {
            contacts: true,
            message_windows: Some(LIMITS),
            attachment_metadata: true,
            read_receipts: ReadReceipts::Silent,
            required_session_state: SessionState::None,
        }
    }

    fn search_contacts(&self, name: &str) -> Result<Vec<Contact>, Failure> {
        self.active()?;
        Ok(self
            .directory
            .iter()
            .filter(|(_, label)| label.as_str() == name)
            .map(|(id, label)| Contact {
                identity: IdentityRef {
                    account: self.account.clone(),
                    id: id.clone(),
                },
                label: label.clone(),
            })
            .collect())
    }

    fn read_messages(&self, request: &SourceQuery<'_>) -> SourcePage {
        self.page(request).unwrap_or_else(SourcePage::Unavailable)
    }

    fn attachment_metadata(&self, parent: &MessageRef) -> Result<Vec<AttachmentMetadata>, Failure> {
        Ok(self.current_parent(parent)?.metadata(parent))
    }
}
