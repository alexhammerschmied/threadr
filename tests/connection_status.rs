use std::cell::Cell;
use threadr_adapter_contract::*;

struct Probe {
    account: AccountRef,
    state: Cell<ConnectionStatus>,
    calls: Cell<usize>,
}

impl Probe {
    fn new(id: &str) -> Self {
        Self {
            account: AccountRef {
                source: SourceId("source-marker".into()),
                id: id.into(),
            },
            state: Cell::new(ConnectionStatus::Unknown),
            calls: Cell::new(0),
        }
    }
}

impl Adapter for Probe {
    fn account(&self) -> &AccountRef {
        &self.account
    }
    fn connection_status(&self) -> ConnectionStatus {
        self.calls.set(self.calls.get() + 1);
        self.state.get()
    }
    fn capabilities(&self) -> SourceCapabilities {
        panic!("capability probe")
    }
    fn search_contacts(&self, _: &str) -> Result<Vec<Contact>, Failure> {
        panic!("contact read")
    }
    fn read_messages(&self, _: &SourceQuery<'_>) -> SourcePage {
        panic!("message read")
    }
    fn attachment_metadata(&self, _: &MessageRef) -> Result<Vec<AttachmentMetadata>, Failure> {
        panic!("attachment read")
    }
}

#[test]
fn missing_signal_is_distinct_from_missing_registration() {
    struct NoSignal(AccountRef);
    impl Adapter for NoSignal {
        fn account(&self) -> &AccountRef {
            &self.0
        }
        fn capabilities(&self) -> SourceCapabilities {
            panic!("no fallback probe")
        }
    }

    let registered = NoSignal(AccountRef {
        source: SourceId("synthetic".into()),
        id: "registered".into(),
    });
    let missing = AccountRef {
        source: SourceId("other".into()),
        id: registered.0.id.clone(),
    };
    let mut connector = Connector::new([&registered as &dyn Adapter]).unwrap();
    let mut proposal = Grants::new("fixture");
    proposal.allow(registered.0.clone(), [Scope::CapabilitiesRead]);
    proposal.allow(missing.clone(), [Scope::CapabilitiesRead]);
    let current = connector.set_grants(&proposal);
    assert_eq!(connector.connection_status(&current, &missing), None);
    assert_eq!(
        connector.connection_status(&current, registered.account()),
        Some(ConnectionStatus::Unknown)
    );
}

#[test]
fn status_only_on_explicit_request_with_current_discovery_grant() {
    let a = Probe::new("contact-marker");
    let b = Probe::new("message-marker");
    let mut connector = Connector::new([&a as &dyn Adapter, &b]).unwrap();
    let mut proposal = Grants::new("fixture");
    proposal.allow(a.account.clone(), [Scope::CapabilitiesRead]);
    proposal.allow(b.account.clone(), [Scope::PeopleRead, Scope::MessagesRead]);
    proposal.allow_all_conversations(b.account.clone());
    let current = connector.set_grants(&proposal);
    assert_eq!(connector.connection_status(&proposal, &a.account), None);
    assert_eq!(connector.connection_status(&current, &b.account), None);
    assert_eq!((a.calls.get(), b.calls.get()), (0, 0));

    use ConnectionStatus::*;
    for (state, label, diagnostic) in [
        (Unknown, "Unbekannt", "Unknown"),
        (Connected, "Verbunden", "Connected"),
        (Offline, "Offline", "Offline"),
        (
            SignInRequired,
            "Erneute Anmeldung erforderlich",
            "SignInRequired",
        ),
        (LimitedHistory, "Eingeschränkte Historie", "LimitedHistory"),
    ] {
        a.state.set(state);
        let result = connector.connection_status(&current, &a.account).unwrap();
        assert_eq!(result.to_string(), label);
        assert_eq!(format!("{result:?}"), diagnostic);
    }
    let revoked = connector.set_grants(&Grants::new("fixture"));
    assert_eq!(connector.connection_status(&current, &a.account), None);
    assert_eq!(connector.connection_status(&revoked, &a.account), None);
    assert_eq!((a.calls.get(), b.calls.get()), (5, 0));
}
