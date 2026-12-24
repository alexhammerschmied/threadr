//! Synthetic, user-local identity authority. Only the trusted host holds `People`.

use crate::{
    AccountRef, Adapter, AllowedConversations, Contact, ConversationRef, Evidence, Failure,
    IdentityRef, Query, SourcePage, SourceQuery,
};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// A trusted, single-user adapter with an exact, contact-only lookup. The broad
/// name search on `Adapter` cannot enforce an identity allowlist before lookup.
pub trait ContactSource: Adapter {
    /// Existing dual-purpose sources gate both lookups together. Exact-only
    /// sources can opt in without advertising broad name search.
    fn supports_exact_contact(&self) -> bool {
        self.capabilities().contacts
    }

    fn contact(&self, identity: &IdentityRef) -> Option<Contact>;

    /// Pure final check after all reads. Sources with independent consent
    /// must override this; otherwise the borrowed host grant is authoritative.
    fn consent_current(&self, _: &IdentityRef) -> bool {
        true
    }

    /// Optional exact address-book check. Never return the underlying card.
    fn match_hint(&self, _: &IdentityRef, _: Hint<'_>) -> Result<Option<Contact>, Failure> {
        Err(Failure::Unsupported)
    }
}

#[derive(Clone, Copy)]
pub enum Hint<'a> {
    Alias(&'a str),
    Phone(&'a str),
}

/// Trusted policy input, never a request credential. All fields default to deny.
#[derive(Clone, Default)]
pub struct Access {
    pub people_read: BTreeSet<AccountRef>,
    pub identities: BTreeSet<IdentityRef>,
    pub people_write: BTreeSet<IdentityRef>,
    pub messages_read: BTreeSet<AccountRef>,
    /// Independently authorized direct conversations and their exact peers.
    pub direct: BTreeMap<ConversationRef, IdentityRef>,
}

impl Access {
    fn sees(&self, id: &IdentityRef) -> bool {
        id.valid() && self.people_read.contains(&id.account) && self.identities.contains(id)
    }
}

type Ids = BTreeSet<IdentityRef>;

fn targets(items: &[IdentityRef]) -> Result<Ids, Failure> {
    let ids: Ids = items.iter().cloned().collect();
    if ids.is_empty() || ids.len() != items.len() {
        return Err(Failure::Denied);
    }
    Ok(ids)
}

struct Grant {
    access: Access,
    epoch: Rc<()>,
}

/// One instance per authenticated connector user. Never give this to an agent.
pub struct People<'a> {
    user: String,
    sources: BTreeMap<AccountRef, &'a dyn ContactSource>,
    agents: BTreeMap<String, Grant>,
    links: BTreeSet<Ids>,
}

/// Borrowed request surface. The host authenticates both names before issuing it.
pub struct Agent<'a> {
    host: &'a People<'a>,
    grant: &'a Grant,
}

/// Only a trusted selection can mint this opaque, in-process reference.
pub struct PersonRef {
    epoch: Rc<()>,
    ids: Ids,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Resolution {
    Unresolved,
    NeedsSelection(Contact),
    Ambiguous(Vec<Contact>),
    Confirmed(Vec<Contact>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    Link,
    Unlink,
}

/// An unapproved request, not permission to change anything.
pub struct Proposal {
    epoch: Rc<()>,
    change: Change,
    ids: Ids,
}

impl Proposal {
    /// For the connector's independent human review surface.
    pub fn requested(&self) -> (Change, &BTreeSet<IdentityRef>) {
        (self.change, &self.ids)
    }
}

impl<'a> People<'a> {
    pub fn new(
        user: &str,
        sources: impl IntoIterator<Item = &'a dyn ContactSource>,
    ) -> Result<Self, Failure> {
        if user.is_empty() {
            return Err(Failure::InvalidRequest);
        }
        let mut registry = BTreeMap::new();
        for source in sources {
            let account = source.account().clone();
            if !account.valid() || registry.insert(account, source).is_some() {
                return Err(Failure::InvalidRequest);
            }
        }
        Ok(Self {
            user: user.into(),
            sources: registry,
            agents: BTreeMap::new(),
            links: BTreeSet::new(),
        })
    }

    /// Trusted replacement only. Even restoring equal values issues a new epoch.
    pub fn set_access(&mut self, agent: &str, access: Access) {
        self.agents.insert(
            agent.into(),
            Grant {
                access,
                epoch: Rc::new(()),
            },
        );
    }

    /// Trusted dispatch only; neither principal comes from an operation payload.
    pub fn agent(&self, user: &str, agent: &str) -> Result<Agent<'_>, Failure> {
        if user != self.user || agent.is_empty() {
            return Err(Failure::Denied);
        }
        let grant = self.agents.get(agent).ok_or(Failure::Denied)?;
        Ok(Agent { host: self, grant })
    }

    /// Trusted human selection of the entire stable target, never a name match.
    pub fn confirm_selection(
        &self,
        user: &str,
        agent: &str,
        approved: &[IdentityRef],
    ) -> Result<PersonRef, Failure> {
        let session = self.agent(user, agent)?;
        let person = PersonRef {
            epoch: Rc::clone(&session.grant.epoch),
            ids: targets(approved)?,
        };
        session.current(&person)?;
        Ok(person)
    }

    /// Trusted human decision, independently specifying the action and all IDs.
    pub fn confirm_change(
        &mut self,
        user: &str,
        agent: &str,
        proposal: Proposal,
        approved: Change,
        approved_ids: &[IdentityRef],
    ) -> Result<(), Failure> {
        let session = self.agent(user, agent)?;
        let ids = targets(approved_ids)?;
        if !Rc::ptr_eq(&session.grant.epoch, &proposal.epoch)
            || proposal.change != approved
            || proposal.ids != ids
        {
            return Err(Failure::Denied);
        }
        session.check_change(approved, &ids)?;
        match approved {
            Change::Link => self.links.insert(ids.clone()),
            Change::Unlink => self.links.remove(&ids),
        };
        // A hidden association must not even invalidate a visible singleton.
        for grant in self.agents.values_mut() {
            if ids.iter().all(|id| grant.access.sees(id)) {
                grant.epoch = Rc::new(());
            }
        }
        Ok(())
    }
}

impl Agent<'_> {
    pub(crate) fn preflight(&self, person: &PersonRef) -> Option<Ids> {
        (Rc::ptr_eq(&self.grant.epoch, &person.epoch)
            && !person.ids.is_empty()
            && (person.ids.len() == 1 || self.host.links.contains(&person.ids))
            && person.ids.iter().all(|id| self.grant.access.sees(id)))
        .then(|| person.ids.clone())
    }

    fn contact(&self, id: &IdentityRef) -> Option<Contact> {
        if !self.grant.access.sees(id) {
            return None;
        }
        let source = self.host.sources.get(&id.account)?;
        if source.account() != &id.account || !source.supports_exact_contact() {
            return None;
        }
        source
            .contact(id)
            .filter(|item| &item.identity == id && !item.label.is_empty())
    }

    pub fn search(&self, name: &str) -> Vec<Contact> {
        if name.is_empty() {
            return Vec::new();
        }
        let mut matches: Vec<_> = self
            .grant
            .access
            .identities
            .iter()
            .filter_map(|id| self.contact(id))
            .filter(|item| item.label == name)
            .collect();
        matches.retain(|item| {
            self.host.sources[&item.identity.account].consent_current(&item.identity)
        });
        matches
    }

    fn current(&self, person: &PersonRef) -> Result<Vec<Contact>, Failure> {
        if !Rc::ptr_eq(&self.grant.epoch, &person.epoch) {
            return Err(Failure::Denied);
        }
        let mut contacts = Vec::new();
        for id in &person.ids {
            contacts.push(self.contact(id).ok_or(Failure::Denied)?);
        }
        if person.ids.len() > 1 && !self.host.links.contains(&person.ids) {
            return Err(Failure::Denied);
        }
        self.check_consent(&person.ids)?;
        Ok(contacts)
    }

    pub fn resolve(&self, name: &str, selection: Option<&PersonRef>) -> Resolution {
        if let Some(person) = selection {
            let Ok(items) = self.current(person) else {
                return Resolution::Unresolved;
            };
            if items.iter().any(|item| item.label == name) {
                return Resolution::Confirmed(items);
            }
            return Resolution::Unresolved;
        }
        Self::candidates(self.search(name))
    }

    /// Check only explicitly requested, visible cards. An incomplete check is
    /// not a unique match. No hint can mint a selection or change a link.
    pub fn address_book(&self, ids: &[IdentityRef], hint: Hint<'_>) -> Result<Resolution, Failure> {
        let (Hint::Alias(value) | Hint::Phone(value)) = hint;
        if value.trim().is_empty() {
            return Err(Failure::InvalidRequest);
        }
        let ids = targets(ids)?;
        if !ids.iter().all(|id| self.grant.access.sees(id)) {
            return Err(Failure::Denied);
        }
        let mut items = Vec::new();
        for id in &ids {
            let source = self.host.sources.get(&id.account).ok_or(Failure::Denied)?;
            if source.account() != &id.account || !source.supports_exact_contact() {
                return Err(Failure::Denied);
            }
            if let Some(item) = source.match_hint(id, hint)? {
                if &item.identity != id || item.label.trim().is_empty() {
                    return Err(Failure::InvalidProvenance);
                }
                items.push(item);
            }
        }
        self.check_consent(&ids)?;
        Ok(Self::candidates(items))
    }

    pub(crate) fn check_consent(&self, ids: &Ids) -> Result<(), Failure> {
        for id in ids {
            let source = self.host.sources.get(&id.account).ok_or(Failure::Denied)?;
            if !source.consent_current(id) {
                return Err(Failure::Denied);
            }
        }
        Ok(())
    }

    fn candidates(mut items: Vec<Contact>) -> Resolution {
        match items.len() {
            0 => Resolution::Unresolved,
            1 => Resolution::NeedsSelection(items.remove(0)),
            _ => Resolution::Ambiguous(items),
        }
    }

    fn check_change(&self, change: Change, ids: &Ids) -> Result<(), Failure> {
        if ids.len() < 2
            || !ids.is_subset(&self.grant.access.people_write)
            || !ids.iter().all(|id| self.contact(id).is_some())
            || self.host.links.contains(ids) != (change == Change::Unlink)
        {
            return Err(Failure::Denied);
        }
        self.check_consent(ids)
    }

    pub fn propose(&self, change: Change, items: &[IdentityRef]) -> Result<Proposal, Failure> {
        let ids = targets(items)?;
        self.check_change(change, &ids)?;
        Ok(Proposal {
            epoch: Rc::clone(&self.grant.epoch),
            change,
            ids,
        })
    }

    /// One exact direct conversation, no groups, files, metadata or resumes.
    pub fn context(&self, person: &PersonRef, query: &Query) -> Result<Vec<Evidence>, Failure> {
        let contacts = self.current(person)?;
        let access = &self.grant.access;
        let room = query.conversation.as_ref().ok_or(Failure::Denied)?;
        let author = access.direct.get(room).ok_or(Failure::Denied)?;
        if !room.valid()
            || query.include_groups
            || query.attachment_metadata
            || !access.messages_read.contains(&room.account)
            || author.account != room.account
            || !contacts.iter().any(|item| &item.identity == author)
        {
            return Err(Failure::Denied);
        }
        if !query.window.valid() || query.page_size == 0 {
            return Err(Failure::InvalidRequest);
        }
        let source = self.host.sources[&room.account];
        let allowed = AllowedConversations::Only(BTreeSet::from([room.clone()]));
        let request = SourceQuery {
            authors: &BTreeSet::from([author.clone()]),
            query,
            allowed_conversations: &allowed,
            continuation: None,
        };
        match crate::checked_page(source, &room.account, source.capabilities(), &request) {
            SourcePage::Complete(items) => {
                self.check_consent(&person.ids)?;
                Ok(items)
            }
            SourcePage::Unavailable(error) => Err(error),
            SourcePage::Partial { .. } => Err(Failure::Unsupported),
        }
    }
}
