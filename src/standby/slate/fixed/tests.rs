use super::*;
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug)]
enum Apply {
    Immediate,
    Late,
}

struct State {
    saved: Vec<u32>,
    live: Option<u32>,
    unhealthy: Option<u32>,
    protected: bool,
    change_during_probe: bool,
    behavior: Apply,
    writes: Vec<u32>,
}

struct Fake(RefCell<State>);

impl Fake {
    fn new() -> Self {
        Self(RefCell::new(State {
            saved: vec![11, 22],
            live: Some(11),
            unhealthy: None,
            protected: true,
            change_during_probe: false,
            behavior: Apply::Immediate,
            writes: Vec::new(),
        }))
    }
}

impl Router for Fake {
    fn selection(&self) -> Result<Tunnel> {
        let state = self.0.borrow();
        if !state.protected {
            return Err("unprotected".into());
        }
        Ok(Tunnel {
            id: 42,
            interface: if state.live == Some(22) {
                "wgclient2"
            } else {
                "wgclient1"
            }
            .into(),
            group: 15,
            peers: state.saved.clone(),
            all_clients: true,
            protected: true,
            mac_scope: false,
        })
    }

    fn identity(&self, _: &Tunnel, peer: u32) -> Result<Identity> {
        match peer {
            11 | 22 => Ok(Identity {
                key: peer.to_string(),
                endpoint: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, peer as u8), 51820),
            }),
            _ => Err("unknown peer".into()),
        }
    }

    fn apply(&self, _: &Tunnel, peer: u32) -> Receipt {
        let mut state = self.0.borrow_mut();
        state.writes.push(peer);
        match state.behavior {
            Apply::Immediate => {
                state.saved = vec![peer];
                state.live = Some(peer);
                Receipt::Acknowledged(Duration::from_millis(300))
            }
            Apply::Late => Receipt::Uncertain,
        }
    }

    fn live(&self, tunnel: &Tunnel, expected: &Identity) -> Option<bool> {
        let state = self.0.borrow();
        let live = state.live?;
        let device = if live == 22 { "wgclient2" } else { "wgclient1" };
        (live.to_string() == expected.key && tunnel.interface == device)
            .then_some(state.unhealthy != Some(live))
    }

    fn uplinks(&self) -> Result<String> {
        Ok("default dev eth0".into())
    }

    fn bound_exit(&self, _: &Tunnel, address: Ipv4Addr) -> Option<Ipv4Addr> {
        assert_eq!(address, Ipv4Addr::new(192, 0, 2, 1));
        let mut state = self.0.borrow_mut();
        if state.change_during_probe {
            state.protected = false;
        }
        let live = state.live?;
        (state.unhealthy != Some(live)).then_some(Ipv4Addr::new(198, 51, 100, live as u8))
    }
}

struct PendingPath(PathBuf);

impl PendingPath {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let index = COUNTER.fetch_add(1, Ordering::Relaxed);
        Self(std::env::temp_dir().join(format!("wg-selector-fixed-{}-{index}", std::process::id())))
    }

    fn select(&self, router: &Fake, peer: u32) -> Result<Report> {
        select_with(
            router,
            &self.0,
            peer,
            Ipv4Addr::new(192, 0, 2, 1),
            Instant::now() + Duration::from_millis(75),
        )
    }
}

impl Drop for PendingPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let _ = fs::remove_file(self.0.with_extension("staging"));
    }
}

#[test]
fn healthy_pin_switch_and_return_from_an_ordered_baseline() {
    let path = PendingPath::new();
    let router = Fake::new();

    for peer in [11, 22, 11] {
        let result = path.select(&router, peer).unwrap();
        assert_eq!(
            result.receipt,
            Receipt::Acknowledged(Duration::from_millis(300))
        );
        assert_eq!(result.saved, Some(vec![peer]));
        assert_eq!(result.live_endpoint.unwrap().ip().octets()[3], peer as u8);
        assert_eq!(result.router_exit.unwrap().octets()[3], peer as u8);
        assert!(result.handshake);
        assert_eq!(result.pending, None);
        assert!(result.json().contains(r#""lan_path":"unverified""#));
    }
    assert_eq!(router.0.borrow().writes, [11, 22, 11]);
}

#[test]
fn unavailable_pin_stays_selected_and_reconnects_without_another_rpc() {
    let path = PendingPath::new();
    let router = Fake::new();
    router.0.borrow_mut().unhealthy = Some(22);

    let failed = path.select(&router, 22).unwrap();
    assert!(matches!(failed.receipt, Receipt::Acknowledged(_)));
    assert_eq!(failed.saved, Some(vec![22]));
    assert!(failed.live_endpoint.is_some());
    assert!(failed.router_exit.is_none());
    assert_eq!(failed.pending, None);

    let retry = path.select(&router, 22).unwrap();
    assert_eq!(retry.receipt, Receipt::NotSent);
    assert!(retry.router_exit.is_none());
    router.0.borrow_mut().unhealthy = None;
    assert!(path.select(&router, 22).unwrap().router_exit.is_some());
    assert_eq!(router.0.borrow().writes, [22]);
}

#[test]
fn a_new_pin_can_restore_service_while_the_old_pin_is_unreachable() {
    let path = PendingPath::new();
    let router = Fake::new();
    router.0.borrow_mut().unhealthy = Some(11);

    let result = path.select(&router, 22).unwrap();
    assert!(result.router_exit.is_some());
    assert_eq!(router.0.borrow().writes, [22]);
    assert_eq!(router.0.borrow().unhealthy, Some(11));
}

#[test]
fn a_lost_receipt_blocks_writes_across_invocations_until_positive_readback() {
    let path = PendingPath::new();
    let router = Fake::new();
    router.0.borrow_mut().behavior = Apply::Late;

    let uncertain = path.select(&router, 22).unwrap();
    assert_eq!(uncertain.receipt, Receipt::Uncertain);
    assert_eq!(uncertain.pending, Some(22));
    assert_eq!(path.select(&router, 11).unwrap().pending, Some(22));
    {
        let mut state = router.0.borrow_mut();
        state.saved = vec![22];
        state.unhealthy = Some(22);
    }
    assert_eq!(path.select(&router, 11).unwrap().pending, Some(22));
    assert_eq!(router.0.borrow().writes, [22]);

    router.0.borrow_mut().live = Some(22);
    let reconciled = path.select(&router, 22).unwrap();
    assert_eq!(reconciled.pending, None);
    assert!(reconciled.router_exit.is_none());

    router.0.borrow_mut().behavior = Apply::Immediate;
    assert!(path.select(&router, 11).unwrap().router_exit.is_some());
    assert_eq!(router.0.borrow().writes, [22, 11]);
}

#[test]
fn invalid_peer_or_unprotected_policy_cannot_write() {
    let path = PendingPath::new();
    let router = Fake::new();
    assert!(path.select(&router, 99).is_err());
    router.0.borrow_mut().protected = false;
    assert!(path.select(&router, 22).is_err());
    assert!(router.0.borrow().writes.is_empty());
}

#[test]
fn reconciliation_clears_a_late_apply_on_its_new_interface_without_a_probe_or_write() {
    let path = PendingPath::new();
    let router = Fake::new();
    let before = router.selection().unwrap();
    Pending::new(&before, 22, router.identity(&before, 22).unwrap())
        .write(&path.0)
        .unwrap();
    let pending = || Pending::read(&path.0).unwrap().unwrap();
    assert_eq!(
        reconcile_pending(&router, &path.0, &before, pending()).unwrap(),
        Some(22)
    );
    {
        let mut state = router.0.borrow_mut();
        state.saved = vec![22];
        state.live = Some(22);
        state.unhealthy = Some(22);
    }
    let after = router.selection().unwrap();
    assert_ne!(after.interface, before.interface);
    assert_eq!(
        reconcile_pending(&router, &path.0, &after, pending()).unwrap(),
        None
    );
    assert!(router.0.borrow().writes.is_empty());
}

#[test]
fn protection_change_during_probe_cannot_verify_the_path() {
    let path = PendingPath::new();
    let router = Fake::new();
    router.0.borrow_mut().change_during_probe = true;
    let report = path.select(&router, 22).unwrap();
    assert_eq!(report.saved, None);
    assert_eq!(report.live_endpoint, None);
    assert_eq!(report.router_exit, None);
}

#[test]
fn interrupted_staging_before_send_does_not_block_a_new_switch() {
    let path = PendingPath::new();
    fs::write(path.0.with_extension("staging"), "partial").unwrap();
    let router = Fake::new();
    assert!(path.select(&router, 22).unwrap().router_exit.is_some());
    assert_eq!(router.0.borrow().writes, [22]);
}

#[test]
fn stock_rpc_projection_and_switch_request_match_the_firmware_contract() {
    // jq is installed on the Slate and can also run this contract check on a
    // development machine. The other selector tests have no jq dependency.
    if std::process::Command::new("jq")
        .arg("--version")
        .output()
        .is_err_and(|error| error.kind() == ErrorKind::NotFound)
    {
        return;
    }
    let run = |query: &str, json: &str| Slate::new().run("jq", &["-ers", query], Some(json));
    let dashboard = r#"{"jsonrpc":"2.0","id":1,"result":{
        "tunnels":[{"tunnel_id":42,"enabled":true,"killswitch":true,
        "from":{"type":"default"},"to":{"type":"default"},
        "via":{"type":"wireguard","via":"wgclient","configs":[{"group_id":15,"id_list":[11,22]}]}}],
        "default_tunnels":[{"enabled":false,"via":{"via":"novpn"}}]}}"#;
    let fields = run(SELECT_QUERY, dashboard).unwrap();
    let tunnel = Tunnel::parse(fields.trim_end()).unwrap();
    assert_eq!(tunnel.peers, [11, 22]);
    assert_eq!(
        set_tunnel_request(&tunnel, 22),
        r#"{"jsonrpc":"2.0","id":1,"method":"call","params":["","vpn-client","set_tunnel",{"enabled":true,"tunnel_id":42,"via":{"type":"wireguard","configs":[{"group_id":15,"id_list":[22]}]}}]}"#
    );

    let standby = r#"{"tunnel_id":43,"enabled":false,"killswitch":true,
        "from":{"type":"exclude_mac"},"to":{"type":"default"},
        "via":{"type":"wireguard","via":"wgclient2","configs":[{"group_id":15,"id_list":[22]}]}}"#;
    let with_standby =
        |rule: &str| dashboard.replace(r#""tunnels":["#, &format!(r#""tunnels":[{rule},"#));
    assert_eq!(run(SELECT_QUERY, &with_standby(standby)).unwrap(), fields);

    for invalid in [
        dashboard.replace(r#""killswitch":true"#, r#""killswitch":false"#),
        dashboard.replace(r#""enabled":false"#, r#""enabled":true"#),
        dashboard.replace("[11,22]", r#"["11 22"]"#),
        dashboard.replace("[11,22]", r#"[11,"11"]"#),
        dashboard.replace("\"result\":{", "\"result\":{\"err_code\":false,"),
        with_standby(&standby.replace(r#""enabled":false"#, r#""enabled":true"#)),
        with_standby(&standby.replace(r#""enabled":false"#, r#""enabled":"false""#)),
        with_standby(&standby.replace(r#","enabled":false"#, "")),
        with_standby(&standby.replace(r#""tunnel_id":43"#, r#""tunnel_id":"42""#)),
    ] {
        assert!(run(SELECT_QUERY, &invalid).is_err(), "{invalid}");
    }
    let ack = r#"{"jsonrpc":"2.0","id":1,"result":{"err_code":"0","tunnel_id":42}}"#;
    assert_eq!(run(ACK_QUERY, ack).unwrap().trim(), "42");
    for invalid in [
        ack.replace("\"id\":1", "\"id\":2"),
        ack.replace("\"0\"", "false"),
        ack.replace("\"0\"", "17"),
        format!("{ack}\n{ack}"),
    ] {
        assert!(run(ACK_QUERY, &invalid).is_err(), "{invalid}");
    }
}
