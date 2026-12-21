//! Volatile control-plane model of an optional relay. There is no transport here.
//!
//! Authentication, handshakes, and role checks are the trusted integration's
//! responsibility. Only that integration may construct the `Trusted*` metadata
//! after those checks. Wire values, selectors, and opaque handles are not proof
//! of authentication. Lookup and probe results describe state; they are not
//! permission to dispatch work, call an adapter, or release a result.
//!
//! Each `Relay` has its own in-process instance marker. Handles are not
//! serializable or transferable between instances, even when serials match.

use std::collections::BTreeMap;
use std::sync::Arc;

pub type TenantId = u64;
pub type ConnectorLabel = u64;
pub type ScopeId = u64;

/// Maximum number of remembered connectors, including offline connectors.
pub const MAX_CONNECTORS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key(TenantId, ConnectorLabel);

/// Tenant of an authenticated application caller.
pub struct TrustedApplication(TenantId);

impl TrustedApplication {
    /// Trusted integration only: use the authenticated application's tenant.
    pub(crate) fn from_authenticated_transport(tenant: TenantId) -> Self {
        Self(tenant)
    }
}

/// Tenant and label of an authenticated outgoing connector peer.
pub struct TrustedConnector(Key);

impl TrustedConnector {
    /// Trusted integration only: use the authenticated connector's metadata.
    pub(crate) fn from_authenticated_transport(tenant: TenantId, label: ConnectorLabel) -> Self {
        Self(Key(tenant, label))
    }
}

/// Authenticated operator authorized to manage this tenant's specific connector.
pub struct TrustedOperator(Key);

impl TrustedOperator {
    /// Trusted integration only: use the connector scope established by the
    /// authentication and operator role checks, not scope asserted in a request.
    pub(crate) fn from_authenticated_transport(tenant: TenantId, label: ConnectorLabel) -> Self {
        Self(Key(tenant, label))
    }
}

struct Stamp {
    instance: Arc<()>,
    serial: u64,
}

struct Issuer {
    instance: Arc<()>,
    last: u64,
}

impl Issuer {
    fn owns(&self, stamp: &Stamp) -> bool {
        Arc::ptr_eq(&self.instance, &stamp.instance)
    }

    fn issue(&mut self) -> Result<Stamp, ControlError> {
        self.last = self
            .last
            .checked_add(1)
            .ok_or(ControlError::SequenceExhausted)?;
        Ok(Stamp {
            instance: Arc::clone(&self.instance),
            serial: self.last,
        })
    }
}

/// Reference to one outgoing connection lifetime, not proof of peer identity.
pub struct ConnectionHandle(Stamp);

/// One-use pairing approval for a particular connection and scope.
pub struct Approval(Stamp);

/// Reference to a paired route. Holding it does not authorize external work.
pub struct RouteHandle(Stamp);

/// Errors for trusted connector and operator control events, not application lookup.
#[derive(Debug, PartialEq, Eq)]
pub enum ControlError {
    Full,
    UnknownConnector,
    AlreadyOnline,
    StaleConnection,
    BindingExists,
    SequenceExhausted,
}

/// Control-plane status only. `Live` is not a successful application answer.
#[derive(Debug, PartialEq, Eq)]
pub enum RouteStatus {
    Unknown,
    Offline,
    Unrouted,
    Live,
}

#[derive(Clone, Copy, Default)]
enum Binding {
    #[default]
    Unrouted,
    Pending {
        scope: ScopeId,
        serial: u64,
    },
    Live {
        scope: ScopeId,
        serial: u64,
    },
}

#[derive(Default)]
struct Slot {
    connection: Option<u64>,
    binding: Binding,
}

fn current_slot<'a>(
    slot: Option<&'a mut Slot>,
    issuer: &Issuer,
    connection: &ConnectionHandle,
) -> Result<&'a mut Slot, ControlError> {
    let slot = slot.ok_or(ControlError::StaleConnection)?;
    if !issuer.owns(&connection.0) || slot.connection != Some(connection.0.serial) {
        return Err(ControlError::StaleConnection);
    }
    Ok(slot)
}

/// Single ordered owner of one bounded, in-memory connector table. Each slot
/// holds at most one pending approval or one live route, never both.
pub struct Relay {
    issuer: Issuer,
    slots: BTreeMap<Key, Slot>,
}

impl Default for Relay {
    fn default() -> Self {
        Self::new()
    }
}

impl Relay {
    pub fn new() -> Self {
        Self {
            issuer: Issuer {
                instance: Arc::new(()),
                last: 0,
            },
            slots: BTreeMap::new(),
        }
    }

    /// Remember a connector from trusted metadata without bringing it online.
    /// Its key remains for offline lookup until this relay instance is dropped;
    /// remembering it grants no access. Repeated registration is a no-op.
    pub fn remember_connector(&mut self, peer: &TrustedConnector) -> Result<(), ControlError> {
        if self.slots.contains_key(&peer.0) {
            return Ok(());
        }
        if self.slots.len() >= MAX_CONNECTORS {
            return Err(ControlError::Full);
        }
        self.slots.insert(peer.0, Slot::default());
        Ok(())
    }

    /// Record a fresh outgoing connection for a remembered connector. The
    /// integration calls this once per newly authenticated connection, not on
    /// replayed events. An already online connection is never replaced.
    pub fn connect_outgoing(
        &mut self,
        peer: &TrustedConnector,
    ) -> Result<ConnectionHandle, ControlError> {
        let slot = self
            .slots
            .get_mut(&peer.0)
            .ok_or(ControlError::UnknownConnector)?;
        if slot.connection.is_some() {
            return Err(ControlError::AlreadyOnline);
        }
        let stamp = self.issuer.issue()?;
        slot.connection = Some(stamp.serial);
        Ok(ConnectionHandle(stamp))
    }

    /// Record an explicit operator approval for exactly this connection and
    /// scope. Connecting or looking up a route never supplies approval.
    pub fn approve(
        &mut self,
        operator: &TrustedOperator,
        connection: &ConnectionHandle,
        scope: ScopeId,
    ) -> Result<Approval, ControlError> {
        let slot = current_slot(self.slots.get_mut(&operator.0), &self.issuer, connection)?;
        if !matches!(slot.binding, Binding::Unrouted) {
            return Err(ControlError::BindingExists);
        }
        let stamp = self.issuer.issue()?;
        slot.binding = Binding::Pending {
            scope,
            serial: stamp.serial,
        };
        Ok(Approval(stamp))
    }

    /// Pair once using a matching approval. The connector label and scope are
    /// selectors inside the application's authenticated tenant. Invalid, stale,
    /// and foreign approvals all fail without consuming a matching tenant's
    /// approval. A matched approval is consumed even if the sequence is exhausted.
    pub fn pair(
        &mut self,
        app: &TrustedApplication,
        label: ConnectorLabel,
        scope: ScopeId,
        approval: &Approval,
    ) -> Option<RouteHandle> {
        if !self.issuer.owns(&approval.0) {
            return None;
        }
        let slot = self.slots.get_mut(&Key(app.0, label))?;
        slot.connection?;
        if !matches!(slot.binding, Binding::Pending { scope: s, serial }
            if s == scope && serial == approval.0.serial)
        {
            return None;
        }
        slot.binding = Binding::Unrouted;
        let stamp = self.issuer.issue().ok()?;
        slot.binding = Binding::Live {
            scope,
            serial: stamp.serial,
        };
        Some(RouteHandle(stamp))
    }

    /// Observe route state for this authenticated tenant and scope only. An
    /// approval not yet paired is unrouted, as is a route for another scope.
    pub fn lookup(
        &self,
        app: &TrustedApplication,
        label: ConnectorLabel,
        scope: ScopeId,
    ) -> RouteStatus {
        match self.slots.get(&Key(app.0, label)) {
            None => RouteStatus::Unknown,
            Some(slot) if slot.connection.is_none() => RouteStatus::Offline,
            Some(slot) if matches!(slot.binding, Binding::Live { scope: s, .. } if s == scope) => {
                RouteStatus::Live
            }
            Some(_) => RouteStatus::Unrouted,
        }
    }

    /// Perform the entire synthetic liveness probe under the ordered owner.
    /// Stale, foreign, and unknown routes all return false. This calls no
    /// callback and returns only an observation, never a permit for later use.
    pub fn probe(
        &mut self,
        app: &TrustedApplication,
        label: ConnectorLabel,
        scope: ScopeId,
        route: &RouteHandle,
    ) -> bool {
        self.issuer.owns(&route.0)
            && self.slots.get(&Key(app.0, label)).is_some_and(|slot| {
                slot.connection.is_some()
                    && matches!(slot.binding, Binding::Live { scope: s, serial }
                if s == scope && serial == route.0.serial)
            })
    }

    /// Evict the current binding, pending or live, without closing the connection.
    /// Any subsequent pairing needs a fresh explicit approval.
    pub fn revoke(
        &mut self,
        operator: &TrustedOperator,
        connection: &ConnectionHandle,
    ) -> Result<(), ControlError> {
        let slot = current_slot(self.slots.get_mut(&operator.0), &self.issuer, connection)?;
        slot.binding = Binding::Unrouted;
        Ok(())
    }

    /// End this connection lifetime and immediately discard any binding.
    pub fn disconnect(
        &mut self,
        peer: &TrustedConnector,
        connection: &ConnectionHandle,
    ) -> Result<(), ControlError> {
        let slot = current_slot(self.slots.get_mut(&peer.0), &self.issuer, connection)?;
        *slot = Slot::default();
        Ok(())
    }

    /// Sleeping also ends the connection lifetime. There is no automatic wake
    /// or reconnect; a new outgoing connection starts unrouted.
    pub fn sleep(
        &mut self,
        peer: &TrustedConnector,
        connection: &ConnectionHandle,
    ) -> Result<(), ControlError> {
        self.disconnect(peer, connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABEL: ConnectorLabel = 7;
    const SCOPE: ScopeId = 9;

    fn identities(tenant: TenantId) -> (TrustedApplication, TrustedConnector, TrustedOperator) {
        (
            TrustedApplication::from_authenticated_transport(tenant),
            TrustedConnector::from_authenticated_transport(tenant, LABEL),
            TrustedOperator::from_authenticated_transport(tenant, LABEL),
        )
    }

    fn connect(relay: &mut Relay, peer: &TrustedConnector) -> ConnectionHandle {
        relay.remember_connector(peer).unwrap();
        relay.connect_outgoing(peer).unwrap()
    }

    #[test]
    fn pairing_and_lookup_stay_inside_the_authenticated_tenant() {
        let mut relay = Relay::new();
        let (a, peer_a, op_a) = identities(1);
        let (b, peer_b, op_b) = identities(2);
        relay.remember_connector(&peer_a).unwrap();
        assert_eq!(relay.lookup(&a, LABEL, SCOPE), RouteStatus::Offline);
        let conn_a = relay.connect_outgoing(&peer_a).unwrap();
        assert_eq!(relay.lookup(&a, LABEL, SCOPE), RouteStatus::Unrouted);
        assert_eq!(relay.lookup(&b, LABEL, SCOPE), RouteStatus::Unknown);
        let conn_b = connect(&mut relay, &peer_b);
        assert_eq!(
            relay.approve(&op_b, &conn_a, SCOPE).err(),
            Some(ControlError::StaleConnection)
        );
        let approval_a = relay.approve(&op_a, &conn_a, SCOPE).unwrap();
        assert_eq!(relay.lookup(&a, LABEL, SCOPE), RouteStatus::Unrouted);
        assert!(relay.pair(&b, LABEL, SCOPE, &approval_a).is_none());
        assert!(relay.pair(&a, LABEL, SCOPE + 1, &approval_a).is_none());
        let route_a = relay.pair(&a, LABEL, SCOPE, &approval_a).unwrap();
        assert_eq!(relay.lookup(&a, LABEL, SCOPE), RouteStatus::Live);
        assert_eq!(relay.lookup(&a, LABEL, SCOPE + 1), RouteStatus::Unrouted);
        assert_eq!(relay.lookup(&b, LABEL, SCOPE), RouteStatus::Unrouted);
        assert!(relay.probe(&a, LABEL, SCOPE, &route_a));
        assert!(!relay.probe(&b, LABEL, SCOPE, &route_a));
        assert!(!relay.probe(&a, LABEL, SCOPE + 1, &route_a));
        assert!(relay.pair(&a, LABEL, SCOPE, &approval_a).is_none());
        let approval_b = relay.approve(&op_b, &conn_b, SCOPE).unwrap();
        let route_b = relay.pair(&b, LABEL, SCOPE, &approval_b).unwrap();
        assert!(relay.probe(&b, LABEL, SCOPE, &route_b));
        assert!(!relay.probe(&a, LABEL, SCOPE, &route_b));
    }

    #[test]
    fn revoke_invalidates_live_and_pending_bindings() {
        let mut relay = Relay::new();
        let (app, peer, op) = identities(1);
        let conn = connect(&mut relay, &peer);
        let approval = relay.approve(&op, &conn, SCOPE).unwrap();
        assert_eq!(
            relay.approve(&op, &conn, SCOPE).err(),
            Some(ControlError::BindingExists)
        );
        let route = relay.pair(&app, LABEL, SCOPE, &approval).unwrap();
        assert_eq!(relay.lookup(&app, LABEL, SCOPE), RouteStatus::Live);
        assert!(relay.probe(&app, LABEL, SCOPE, &route));
        relay.revoke(&op, &conn).unwrap();
        assert_eq!(relay.lookup(&app, LABEL, SCOPE), RouteStatus::Unrouted);
        assert!(!relay.probe(&app, LABEL, SCOPE, &route));
        assert!(relay.pair(&app, LABEL, SCOPE, &approval).is_none());
        let pending = relay.approve(&op, &conn, SCOPE).unwrap();
        relay.revoke(&op, &conn).unwrap();
        assert!(relay.pair(&app, LABEL, SCOPE, &pending).is_none());
    }

    #[test]
    fn disconnect_evicts_active_and_pending_state_before_reconnect() {
        let mut relay = Relay::new();
        let (a, peer_a, op_a) = identities(1);
        let (b, peer_b, op_b) = identities(2);
        let conn_a = connect(&mut relay, &peer_a);
        let conn_b = connect(&mut relay, &peer_b);
        let approval_a = relay.approve(&op_a, &conn_a, SCOPE).unwrap();
        let route_a = relay.pair(&a, LABEL, SCOPE, &approval_a).unwrap();
        let pending_b = relay.approve(&op_b, &conn_b, SCOPE).unwrap();
        relay.disconnect(&peer_a, &conn_a).unwrap();
        relay.disconnect(&peer_b, &conn_b).unwrap();
        assert_eq!(relay.lookup(&a, LABEL, SCOPE), RouteStatus::Offline);
        assert_eq!(relay.lookup(&b, LABEL, SCOPE), RouteStatus::Offline);
        assert!(!relay.probe(&a, LABEL, SCOPE, &route_a));
        assert!(relay.pair(&b, LABEL, SCOPE, &pending_b).is_none());

        let fresh_a = relay.connect_outgoing(&peer_a).unwrap();
        let fresh_b = relay.connect_outgoing(&peer_b).unwrap();
        assert_eq!(relay.lookup(&a, LABEL, SCOPE), RouteStatus::Unrouted);
        assert_eq!(
            relay.disconnect(&peer_a, &conn_a),
            Err(ControlError::StaleConnection)
        );
        let new_a = relay.approve(&op_a, &fresh_a, SCOPE).unwrap();
        let new_b = relay.approve(&op_b, &fresh_b, SCOPE).unwrap();
        assert!(relay.pair(&a, LABEL, SCOPE, &approval_a).is_none());
        assert!(relay.pair(&b, LABEL, SCOPE, &pending_b).is_none());
        let new_route_a = relay.pair(&a, LABEL, SCOPE, &new_a).unwrap();
        let new_route_b = relay.pair(&b, LABEL, SCOPE, &new_b).unwrap();
        assert!(relay.probe(&a, LABEL, SCOPE, &new_route_a));
        assert!(relay.probe(&b, LABEL, SCOPE, &new_route_b));
        assert!(!relay.probe(&a, LABEL, SCOPE, &route_a));
        relay.sleep(&peer_a, &fresh_a).unwrap();
        assert_eq!(relay.lookup(&a, LABEL, SCOPE), RouteStatus::Offline);
        assert!(!relay.probe(&a, LABEL, SCOPE, &new_route_a));
        assert_eq!(
            relay.approve(&op_a, &fresh_a, SCOPE).err(),
            Some(ControlError::StaleConnection)
        );
    }

    #[test]
    fn admission_is_bounded_even_when_connectors_are_offline() {
        let mut relay = Relay::new();
        for tenant in 0..MAX_CONNECTORS as u64 {
            let (_, peer, _) = identities(tenant);
            relay.remember_connector(&peer).unwrap();
        }
        let (_, known, _) = identities(0);
        relay.remember_connector(&known).unwrap();
        let conn = relay.connect_outgoing(&known).unwrap();
        assert_eq!(
            relay.connect_outgoing(&known).err(),
            Some(ControlError::AlreadyOnline)
        );
        relay.disconnect(&known, &conn).unwrap();
        let (app, extra, _) = identities(MAX_CONNECTORS as u64);
        assert_eq!(relay.remember_connector(&extra), Err(ControlError::Full));
        assert_eq!(
            relay.connect_outgoing(&extra).err(),
            Some(ControlError::UnknownConnector)
        );
        assert_eq!(relay.lookup(&app, LABEL, SCOPE), RouteStatus::Unknown);
    }

    #[test]
    fn identical_serials_in_other_instances_confer_nothing() {
        let mut first = Relay::new();
        let mut second = Relay::new();
        let (app, peer, op) = identities(1);
        let first_conn = connect(&mut first, &peer);
        let second_conn = connect(&mut second, &peer);
        assert_eq!(
            second.approve(&op, &first_conn, SCOPE).err(),
            Some(ControlError::StaleConnection)
        );
        let first_approval = first.approve(&op, &first_conn, SCOPE).unwrap();
        let second_approval = second.approve(&op, &second_conn, SCOPE).unwrap();
        assert!(second.pair(&app, LABEL, SCOPE, &first_approval).is_none());
        let first_route = first.pair(&app, LABEL, SCOPE, &first_approval).unwrap();
        let second_route = second.pair(&app, LABEL, SCOPE, &second_approval).unwrap();
        assert!(!second.probe(&app, LABEL, SCOPE, &first_route));
        assert!(second.probe(&app, LABEL, SCOPE, &second_route));
    }

    #[test]
    fn sequence_exhaustion_never_wraps_or_blocks_eviction() {
        let mut relay = Relay::new();
        let (app, peer, op) = identities(1);
        let conn = connect(&mut relay, &peer);
        relay.issuer.last = u64::MAX - 1;
        let approval = relay.approve(&op, &conn, SCOPE).unwrap();
        assert!(relay.pair(&app, LABEL, SCOPE, &approval).is_none());
        assert_eq!(relay.lookup(&app, LABEL, SCOPE), RouteStatus::Unrouted);
        assert_eq!(
            relay.approve(&op, &conn, SCOPE).err(),
            Some(ControlError::SequenceExhausted)
        );
        relay.disconnect(&peer, &conn).unwrap();
        assert_eq!(
            relay.connect_outgoing(&peer).err(),
            Some(ControlError::SequenceExhausted)
        );
        assert_eq!(relay.lookup(&app, LABEL, SCOPE), RouteStatus::Offline);
    }
}
