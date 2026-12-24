use std::cell::Cell;
use threadr_adapter_contract::google_contacts::{Card, GoogleContacts, PeopleApi};
use threadr_adapter_contract::identity::{Access, ContactSource, Hint, People, Resolution};
use threadr_adapter_contract::{Adapter, Contact, Failure, IdentityRef};

#[derive(Default)]
struct Synthetic {
    revoked: Cell<bool>,
    reads: Cell<usize>,
}

impl PeopleApi for Synthetic {
    fn authorized(&self, _: &IdentityRef) -> bool {
        !self.revoked.get()
    }

    fn get(&self, id: &IdentityRef) -> Result<Option<Card>, Failure> {
        assert!(!self.revoked.get());
        self.reads.set(self.reads.get() + 1);
        let mut identity = id.clone();
        match id.id.as_str() {
            "bad" => identity.account.id = "other".into(),
            "offline" => return Err(Failure::Offline),
            "1" | "2" => (),
            _ => panic!("out of scope"),
        }
        Ok(Some(Card {
            contact: Contact {
                identity,
                label: format!("fixture-{}", id.id),
            },
            aliases: vec![format!("alias-{}", id.id), "same".into()],
            phones: vec!["shared-number".into()],
        }))
    }
}

#[test]
fn exact_book_does_not_advertise_connector_name_search() {
    use threadr_adapter_contract::{Availability, Connector, Grants, Scope};

    let api = Synthetic::default();
    let book = GoogleContacts::new("local", &api);
    let account = book.account();
    let mut connector = Connector::new([&book as &dyn Adapter]).unwrap();
    let mut grants = Grants::new("agent");
    grants.allow(
        account.clone(),
        [Scope::CapabilitiesRead, Scope::PeopleRead],
    );
    let grants = connector.set_grants(&grants);
    let catalog = connector.capabilities(&grants);
    for op in ["people.search", "people.resolve"] {
        assert_eq!(
            connector.operation(&grants, account, op),
            Availability::Unsupported
        );
        assert_eq!(catalog[account].operations[op], Availability::Unsupported);
    }
    let search = connector.search_people(&grants, "fixture-1");
    assert!(search.candidates.is_empty());
    assert_eq!(search.coverage[account], Err(Failure::Unsupported));
    assert_eq!(api.reads.get(), 0);
}

#[test]
fn same_resource_and_label_in_two_accounts_remain_distinct() {
    let first = Synthetic::default();
    let second = Synthetic::default();
    let a = GoogleContacts::new("a", &first);
    let b = GoogleContacts::new("b", &second);
    let sources: [&dyn ContactSource; 2] = [&a, &b];
    let mut host = People::new("u", sources).unwrap();
    let ids = sources.map(|source| IdentityRef {
        account: source.account().clone(),
        id: "1".into(),
    });
    let mut access = Access::default();
    access
        .people_read
        .extend(ids.each_ref().map(|id| id.account.clone()));
    access.identities.extend(ids.clone());
    host.set_access("agent", access);
    let agent = host.agent("u", "agent").unwrap();
    let lookup = || agent.address_book(&ids, Hint::Alias("alias-1"));
    let Ok(Resolution::Ambiguous(items)) = lookup() else {
        panic!("account collision suppressed");
    };
    assert!(items.iter().map(|c| &c.identity).eq(ids.iter()));
    assert_eq!(items[0].label, items[1].label);
    assert_eq!(items[0].identity.account.source.0, "google_contacts");
    second.revoked.set(true);
    assert_eq!(lookup(), Err(Failure::Denied));
    assert_eq!(second.reads.get(), 1);
}

#[test]
fn revocation_during_read_discards_the_candidate_and_blocks_approval() {
    use threadr_adapter_contract::identity::Change;

    #[derive(Default)]
    struct RevokingApi {
        api: Synthetic,
        revoke_on_return: Cell<bool>,
    }
    impl PeopleApi for RevokingApi {
        fn authorized(&self, id: &IdentityRef) -> bool {
            self.api.authorized(id)
        }
        fn get(&self, id: &IdentityRef) -> Result<Option<Card>, Failure> {
            let result = self.api.get(id);
            self.api.revoked.set(self.revoke_on_return.get());
            result
        }
    }
    let api = RevokingApi::default();
    let book = GoogleContacts::new("local", &api);
    let ids = ["1", "2"].map(|key| IdentityRef {
        account: book.account().clone(),
        id: key.into(),
    });
    let mut host = People::new("u", [&book as &dyn ContactSource]).unwrap();
    let mut access = Access::default();
    access.people_read.insert(book.account().clone());
    access.identities.extend(ids.clone());
    access.people_write.extend(ids.clone());
    host.set_access("a", access);
    let agent = host.agent("u", "a").unwrap();
    let proposal = agent.propose(Change::Link, &ids).unwrap();
    api.revoke_on_return.set(true);
    assert_eq!(
        agent.address_book(&ids[..1], Hint::Alias("alias-1")),
        Err(Failure::Denied)
    );
    assert_eq!(
        host.confirm_change("u", "a", proposal, Change::Link, &ids),
        Err(Failure::Denied)
    );
    assert_eq!(api.api.reads.get(), 3);
}

#[test]
fn second_read_revokes_first_for_lookup_and_pending_link() {
    use threadr_adapter_contract::identity::Change;

    #[derive(Default)]
    struct Selective {
        api: Synthetic,
        armed: Cell<bool>,
        first_revoked: Cell<bool>,
    }
    impl PeopleApi for Selective {
        fn authorized(&self, id: &IdentityRef) -> bool {
            id.id != "1" || !self.first_revoked.get()
        }
        fn get(&self, id: &IdentityRef) -> Result<Option<Card>, Failure> {
            assert!(self.authorized(id));
            if id.id == "2" && self.armed.get() {
                self.first_revoked.set(true);
            }
            self.api.get(id)
        }
    }
    let api = Selective::default();
    let book = GoogleContacts::new("local", &api);
    let ids = ["1", "2"].map(|key| IdentityRef {
        account: book.account().clone(),
        id: key.into(),
    });
    let mut host = People::new("u", [&book as &dyn ContactSource]).unwrap();
    let mut access = Access::default();
    access.people_read.insert(book.account().clone());
    access.identities.extend(ids.clone());
    access.people_write.extend(ids.clone());
    host.set_access("a", access);
    let agent = host.agent("u", "a").unwrap();
    let proposal = agent.propose(Change::Link, &ids).unwrap();
    api.armed.set(true);
    for alias in ["same", "alias-2"] {
        api.first_revoked.set(false);
        assert_eq!(
            agent.address_book(&ids, Hint::Alias(alias)),
            Err(Failure::Denied)
        );
        assert!(api.first_revoked.get());
    }
    api.first_revoked.set(false);
    assert_eq!(
        host.confirm_change("u", "a", proposal, Change::Link, &ids),
        Err(Failure::Denied)
    );
    assert!(api.first_revoked.get());
    api.armed.set(false);
    api.first_revoked.set(false);
    assert!(host.confirm_selection("u", "a", &ids).is_err());
    host.agent("u", "a")
        .unwrap()
        .propose(Change::Link, &ids)
        .unwrap();
}

#[test]
fn hints_are_scoped_candidates_not_links() {
    let api = Synthetic::default();
    let book = GoogleContacts::new("local", &api);
    let id = |key: &str| IdentityRef {
        account: book.account().clone(),
        id: key.into(),
    };
    let mut host = People::new("u", [&book as &dyn ContactSource]).unwrap();
    let ids = [id("1"), id("2")];
    let mut access = Access::default();
    access.identities.extend(ids.clone());
    access.identities.extend([id("bad"), id("offline")]);
    let phone = Hint::Phone("shared-number");
    host.set_access("a", access.clone());
    let lookup = |host: &People<'_>| host.agent("u", "a").unwrap().address_book(&ids, phone);
    assert_eq!(lookup(&host), Err(Failure::Denied));
    access.people_read.insert(book.account().clone());
    host.set_access("a", access.clone());
    let agent = host.agent("u", "a").unwrap();
    assert_eq!(
        agent.address_book(&[id("1"), id("hidden")], phone),
        Err(Failure::Denied)
    );
    assert_eq!(api.reads.get(), 0);
    for hint in [phone, Hint::Alias("same")] {
        let result = agent.address_book(&ids, hint).unwrap();
        let Resolution::Ambiguous(items) = result else {
            panic!("missing conflict");
        };
        assert!(items.iter().map(|c| &c.identity).eq(ids.iter()));
    }
    assert!(host.confirm_selection("u", "a", &ids).is_err());
    assert_eq!(
        agent.address_book(&ids, Hint::Alias("alias-1")),
        Ok(Resolution::NeedsSelection(Contact {
            identity: id("1"),
            label: "fixture-1".into(),
        }))
    );
    assert_eq!(
        agent.address_book(&ids, Hint::Phone("number")),
        Ok(Resolution::Unresolved)
    );
    assert_eq!(
        agent.address_book(&[id("bad")], phone),
        Err(Failure::InvalidProvenance)
    );
    assert_eq!(
        agent.address_book(&[id("1"), id("offline")], phone),
        Err(Failure::Offline)
    );
    let selected = host.confirm_selection("u", "a", &ids[..1]).unwrap();
    let before = api.reads.get();
    api.revoked.set(true);
    assert_eq!(lookup(&host), Err(Failure::Denied));
    assert_eq!(
        agent.resolve("fixture-1", Some(&selected)),
        Resolution::Unresolved
    );
    host.set_access("a", Access::default());
    api.revoked.set(false);
    assert_eq!(lookup(&host), Err(Failure::Denied));
    host.set_access("a", access);
    let agent = host.agent("u", "a").unwrap();
    assert_eq!(
        agent.resolve("fixture-1", Some(&selected)),
        Resolution::Unresolved
    );
    assert_eq!(api.reads.get(), before);
}
