//! Optional, synchronous event-reference delivery. No polling, history,
//! background tasks, content reads, retries, or persistent state.
//!
//! The trusted host supplies the authenticated agent, explicit human opt-in,
//! current source head and live observations. Never derive them from agent
//! request fields. Only ordered sources with stable, strictly increasing,
//! non-reused event IDs per canonical conversation are supported. A duplicate
//! must retain its original ID. Stop the activation on disconnect, loss of
//! provider access or sequence reset. Re-enable only at the new live head.

use super::{Action, Authority, TrustedPrincipal, valid_message};
use crate::{ConversationRef, Failure, MessageRef};
use std::num::NonZeroU64;
use std::sync::Arc;

/// Trusted source capability and current position, not a replay cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Support {
    Unsupported,
    MessageCreated { head: u64 },
}

/// Trusted provenance, determined independently of message text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    IncomingHuman,
    Outgoing,
    Agent,
    Unknown,
}

/// Observations cannot carry excerpts, files, subjects or reply instructions.
#[derive(Clone, Copy)]
pub enum Observation<'a> {
    MessageCreated {
        message: &'a MessageRef,
        origin: Origin,
    },
    Unsupported,
    Missed,
}

/// The entire outward projection. This is not a message-read or send grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EventRef<'a> {
    pub id: NonZeroU64,
    pub message: &'a MessageRef,
}

/// Opaque, instance- and activation-bound handle. No wire representation.
pub struct Activation {
    conversation: ConversationRef,
    generation: Arc<()>,
}

pub(super) struct Active {
    generation: Arc<()>,
    through: u64,
}

impl Authority {
    /// Trusted human opt-in only, separate from installing events.read.
    /// Even an account-wide right requires activation of an exact conversation.
    /// Replacing an activation invalidates every earlier handle.
    pub fn enable_events(
        &mut self,
        agent: &TrustedPrincipal,
        conversation: &ConversationRef,
        support: Support,
    ) -> Result<Activation, Failure> {
        let policy = self.agents.get_mut(agent).ok_or(Failure::Denied)?;
        if !policy
            .rights
            .permits(Action::EventsRead, &conversation.account, conversation)
        {
            return Err(Failure::Denied);
        }
        policy.events.remove(conversation);
        let Support::MessageCreated { head } = support else {
            return Err(Failure::Unsupported);
        };
        let generation = Arc::new(());
        policy.events.insert(
            conversation.clone(),
            Active {
                generation: Arc::clone(&generation),
                through: head,
            },
        );
        Ok(Activation {
            conversation: conversation.clone(),
            generation,
        })
    }

    /// Trusted revocation is immediate and idempotent. There is no queue.
    pub fn revoke_events(&mut self, agent: &TrustedPrincipal, conversation: &ConversationRef) {
        if let Some(policy) = self.agents.get_mut(agent) {
            policy.events.remove(conversation);
        }
    }

    /// Synchronous events.list boundary for one current source observation.
    /// Only the trusted host may submit observations, never a remote caller.
    /// Recheck current rights and activation before exposing any reference.
    /// Missing, duplicate, stale and non-human events yield no reference.
    /// Advancing past gaps deliberately makes late arrivals ineligible.
    pub fn events_list<'a>(
        &mut self,
        agent: &TrustedPrincipal,
        activation: &Activation,
        id: NonZeroU64,
        observation: Observation<'a>,
    ) -> Result<Option<EventRef<'a>>, Failure> {
        let conversation = &activation.conversation;
        let policy = self.agents.get_mut(agent).ok_or(Failure::Denied)?;
        if !policy
            .rights
            .permits(Action::EventsRead, &conversation.account, conversation)
        {
            return Err(Failure::Denied);
        }
        let active = policy
            .events
            .get_mut(conversation)
            .filter(|active| Arc::ptr_eq(&active.generation, &activation.generation))
            .ok_or(Failure::Denied)?;
        if id.get() <= active.through {
            return Ok(None);
        }
        if let Observation::MessageCreated { message, .. } = observation
            && (!valid_message(message) || &message.conversation != conversation)
        {
            return Err(Failure::InvalidProvenance);
        }
        active.through = id.get();
        match observation {
            Observation::MessageCreated {
                message,
                origin: Origin::IncomingHuman,
            } => Ok(Some(EventRef { id, message })),
            Observation::Unsupported => Err(Failure::Unsupported),
            Observation::MessageCreated { .. } | Observation::Missed => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::{Disposition, Rights};
    use crate::{AccountRef, SourceId, ThreadRef};

    fn agent(name: &str) -> TrustedPrincipal {
        TrustedPrincipal::from_authenticated_agent(name).unwrap()
    }

    fn room(source: &str, account: &str, id: &str) -> ConversationRef {
        ConversationRef {
            account: AccountRef {
                source: SourceId(source.into()),
                id: account.into(),
            },
            id: id.into(),
        }
    }

    fn message(room: &ConversationRef, id: &str) -> MessageRef {
        MessageRef {
            conversation: room.clone(),
            thread: Some(ThreadRef {
                conversation: room.clone(),
                id: "topic".into(),
            }),
            id: id.into(),
        }
    }

    fn incoming(message: &MessageRef) -> Observation<'_> {
        Observation::MessageCreated {
            message,
            origin: Origin::IncomingHuman,
        }
    }

    fn id(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }

    fn grant(room: &ConversationRef) -> Rights {
        let mut rights = Rights::default();
        assert!(rights.allow_conversation(Action::EventsRead, room.clone()));
        rights
    }

    fn enable(
        authority: &mut Authority,
        who: &TrustedPrincipal,
        room: &ConversationRef,
        head: u64,
    ) -> Activation {
        authority
            .enable_events(who, room, Support::MessageCreated { head })
            .unwrap()
    }

    #[test]
    fn default_off_and_independent_grant_and_activation() {
        let mut authority = Authority::default();
        let who = agent("alpha");
        let room = room("chat", "one", "direct");
        let supported = Support::MessageCreated { head: 5 };
        assert!(matches!(
            authority.enable_events(&who, &room, supported),
            Err(Failure::Denied)
        ));
        let mut ordinary = Rights::default();
        assert!(ordinary.allow_account_wide(Action::Read, room.account.clone()));
        assert!(ordinary.allow_account_wide(Action::Send, room.account.clone()));
        authority.replace_rights(&who, ordinary).unwrap();
        assert!(matches!(
            authority.enable_events(&who, &room, supported),
            Err(Failure::Denied)
        ));
        assert_eq!(
            authority.check_read(&who, &room.account, &room).disposition,
            Disposition::Allow
        );
        authority.replace_rights(&who, grant(&room)).unwrap();
        assert!(authority.agents[&who].events.is_empty());
        assert!(matches!(
            authority.enable_events(&who, &room, Support::Unsupported),
            Err(Failure::Unsupported)
        ));
        assert!(authority.agents[&who].events.is_empty());
        let activation = enable(&mut authority, &who, &room, 5);
        let item = message(&room, "m6");
        assert_eq!(
            authority.events_list(&who, &activation, id(6), incoming(&item)),
            Ok(Some(EventRef {
                id: id(6),
                message: &item,
            }))
        );
        assert_eq!(
            authority.check_read(&who, &room.account, &room).disposition,
            Disposition::Deny
        );
    }

    #[test]
    fn rejects_foreign_and_malformed_references_and_unsupported_types() {
        let mut authority = Authority::default();
        let who = agent("alpha");
        let home = room("chat", "one", "direct");
        authority.replace_rights(&who, grant(&home)).unwrap();
        let activation = enable(&mut authority, &who, &home, 0);
        for foreign in [
            room("mail", "one", "direct"),
            room("chat", "two", "direct"),
            room("chat", "one", "other"),
        ] {
            assert!(matches!(
                authority.enable_events(&who, &foreign, Support::MessageCreated { head: 0 }),
                Err(Failure::Denied)
            ));
            let item = message(&foreign, "m1");
            assert_eq!(
                authority.events_list(&who, &activation, id(1), incoming(&item)),
                Err(Failure::InvalidProvenance)
            );
        }
        let mut inconsistent = message(&home, "m1");
        inconsistent.thread.as_mut().unwrap().conversation.id = "other".into();
        for invalid in [inconsistent, message(&home, "")] {
            assert_eq!(
                authority.events_list(&who, &activation, id(1), incoming(&invalid)),
                Err(Failure::InvalidProvenance)
            );
        }
        assert_eq!(
            authority.events_list(&who, &activation, id(1), Observation::Unsupported),
            Err(Failure::Unsupported)
        );
        let item = message(&home, "m1");
        assert_eq!(
            authority.events_list(&who, &activation, id(1), incoming(&item)),
            Ok(None)
        );
    }

    #[test]
    fn revocation_and_replacement_never_restore_old_handles() {
        let mut authority = Authority::default();
        let who = agent("alpha");
        let other = agent("beta");
        let home = room("chat", "one", "direct");
        let item = message(&home, "m9");
        let rights = grant(&home);
        authority.replace_rights(&who, rights.clone()).unwrap();
        authority.replace_rights(&other, rights.clone()).unwrap();
        let old = enable(&mut authority, &who, &home, 0);
        let _other = enable(&mut authority, &other, &home, 0);
        assert_eq!(
            authority.events_list(&other, &old, id(9), incoming(&item)),
            Err(Failure::Denied)
        );
        authority.revoke_events(&who, &home);
        authority.revoke_events(&who, &home);
        assert_eq!(
            authority.events_list(&who, &old, id(9), incoming(&item)),
            Err(Failure::Denied)
        );
        let fresh = enable(&mut authority, &who, &home, 9);
        assert_eq!(
            authority.events_list(&who, &old, id(10), incoming(&item)),
            Err(Failure::Denied)
        );
        assert_eq!(
            authority.events_list(&who, &fresh, id(9), incoming(&item)),
            Ok(None)
        );
        authority.replace_rights(&who, rights.clone()).unwrap();
        assert_eq!(
            authority.events_list(&who, &fresh, id(10), incoming(&item)),
            Err(Failure::Denied)
        );
        let prior = enable(&mut authority, &who, &home, 10);
        authority.replace_rights(&who, Rights::default()).unwrap();
        authority.replace_rights(&who, rights.clone()).unwrap();
        let _current = enable(&mut authority, &who, &home, 11);
        assert_eq!(
            authority.events_list(&who, &prior, id(12), incoming(&item)),
            Err(Failure::Denied)
        );
        let mut restarted = Authority::default();
        restarted.replace_rights(&who, rights).unwrap();
        let _new = enable(&mut restarted, &who, &home, 11);
        assert_eq!(
            restarted.events_list(&who, &prior, id(12), incoming(&item)),
            Err(Failure::Denied)
        );
    }

    #[test]
    fn skips_history_gaps_duplicates_and_out_of_order_arrivals() {
        let mut authority = Authority::default();
        let who = agent("alpha");
        let home = room("chat", "one", "direct");
        authority.replace_rights(&who, grant(&home)).unwrap();
        let activation = enable(&mut authority, &who, &home, 5);
        let item = message(&home, "m8");
        assert_eq!(
            authority.events_list(&who, &activation, id(5), incoming(&item)),
            Ok(None)
        );
        assert_eq!(
            authority.events_list(&who, &activation, id(6), Observation::Missed),
            Ok(None)
        );
        assert_eq!(
            authority.events_list(&who, &activation, id(8), incoming(&item)),
            Ok(Some(EventRef {
                id: id(8),
                message: &item,
            }))
        );
        for n in [8, 7, 6, 1] {
            assert_eq!(
                authority.events_list(&who, &activation, id(n), incoming(&item)),
                Ok(None)
            );
        }
        let next = message(&home, "m9");
        assert!(
            authority
                .events_list(&who, &activation, id(9), incoming(&next))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn rejects_reply_echoes_automation_and_unverified_origins() {
        let mut authority = Authority::default();
        let who = agent("alpha");
        let home = room("chat", "one", "direct");
        authority.replace_rights(&who, grant(&home)).unwrap();
        let activation = enable(&mut authority, &who, &home, 0);
        let item = message(&home, "reply");
        for (n, origin) in [
            (1, Origin::Outgoing),
            (2, Origin::Agent),
            (3, Origin::Unknown),
        ] {
            let observation = Observation::MessageCreated {
                message: &item,
                origin,
            };
            assert_eq!(
                authority.events_list(&who, &activation, id(n), observation),
                Ok(None)
            );
            assert_eq!(
                authority.events_list(&who, &activation, id(n), incoming(&item)),
                Ok(None)
            );
        }
        let human = message(&home, "human");
        assert!(
            authority
                .events_list(&who, &activation, id(4), incoming(&human))
                .unwrap()
                .is_some()
        );
    }
}
