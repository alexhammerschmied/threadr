//! One-shot local display with synthetic session states only.
use threadr_adapter_contract::{
    AccountRef, Adapter, ConnectionStatus, Connector, Grants, Scope, SourceCapabilities, SourceId,
};

struct Fixture(AccountRef, ConnectionStatus);

impl Adapter for Fixture {
    fn account(&self) -> &AccountRef {
        &self.0
    }

    fn connection_status(&self) -> ConnectionStatus {
        self.1
    }

    fn capabilities(&self) -> SourceCapabilities {
        unreachable!("status does not require capability probes")
    }
}

fn main() {
    let fixtures = [
        ConnectionStatus::Offline,
        ConnectionStatus::SignInRequired,
        ConnectionStatus::LimitedHistory,
        ConnectionStatus::Connected,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, state)| {
        Fixture(
            AccountRef {
                source: SourceId("synthetic".into()),
                id: i.to_string(),
            },
            state,
        )
    })
    .collect::<Vec<_>>();
    let mut connector = Connector::new(fixtures.iter().map(|a| a as &dyn Adapter)).unwrap();
    let mut proposal = Grants::new("fixture");
    for fixture in &fixtures[..3] {
        proposal.allow(fixture.0.clone(), [Scope::CapabilitiesRead]);
    }
    let grants = connector.set_grants(&proposal);
    for (i, fixture) in fixtures.iter().enumerate() {
        if let Some(status) = connector.connection_status(&grants, fixture.account()) {
            println!("Connector {}: {status}", i + 1);
        }
    }
}
