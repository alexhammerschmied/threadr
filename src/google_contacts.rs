//! Synthetic Google Contacts boundary. No listing, synchronization or cache.
use crate::identity::{ContactSource, Hint};
use crate::{
    AccountRef, Adapter, Contact, Failure, IdentityRef, ReadReceipts, SessionState,
    SourceCapabilities, SourceId,
};

pub struct Card {
    pub contact: Contact,
    pub aliases: Vec<String>,
    pub phones: Vec<String>,
}

/// Trusted host binding. Check current consent without reading contact data.
/// `get` must also enforce that consent at read time, for this exact resource.
pub trait PeopleApi {
    fn authorized(&self, id: &IdentityRef) -> bool;
    fn get(&self, id: &IdentityRef) -> Result<Option<Card>, Failure>;
}

pub struct GoogleContacts<'a> {
    account: AccountRef,
    api: &'a dyn PeopleApi,
}

impl<'a> GoogleContacts<'a> {
    pub fn new(account: &str, api: &'a dyn PeopleApi) -> Self {
        Self {
            account: AccountRef {
                source: SourceId("google_contacts".into()),
                id: account.into(),
            },
            api,
        }
    }

    fn card(&self, id: &IdentityRef) -> Result<Option<Card>, Failure> {
        if !self.consent_current(id) {
            return Err(Failure::Denied);
        }
        let card = self.api.get(id)?;
        // Discard an in-flight result if consent changed during the read.
        if !self.api.authorized(id) {
            return Err(Failure::Denied);
        }
        if let Some(row) = &card
            && (row.contact.identity != *id || row.contact.label.trim().is_empty())
        {
            return Err(Failure::InvalidProvenance);
        }
        Ok(card)
    }
}

impl Adapter for GoogleContacts<'_> {
    fn account(&self) -> &AccountRef {
        &self.account
    }

    fn capabilities(&self) -> SourceCapabilities {
        SourceCapabilities {
            contacts: false,
            message_windows: None,
            attachment_metadata: false,
            read_receipts: ReadReceipts::Unknown,
            required_session_state: SessionState::None,
        }
    }
}

impl ContactSource for GoogleContacts<'_> {
    fn supports_exact_contact(&self) -> bool {
        true
    }

    fn consent_current(&self, id: &IdentityRef) -> bool {
        id.valid() && id.account == self.account && self.api.authorized(id)
    }

    fn contact(&self, id: &IdentityRef) -> Option<Contact> {
        self.card(id).ok().flatten().map(|row| row.contact)
    }

    fn match_hint(&self, id: &IdentityRef, hint: Hint<'_>) -> Result<Option<Contact>, Failure> {
        let Some(row) = self.card(id)? else {
            return Ok(None);
        };
        let matched = match hint {
            Hint::Alias(alias) => row.aliases.iter().any(|a| a == alias),
            Hint::Phone(phone) => row.phones.iter().any(|p| p == phone),
        };
        Ok(matched.then_some(row.contact))
    }
}
