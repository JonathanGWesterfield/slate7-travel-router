use super::{EXIT_HOST, EXIT_URL, GET_TUNNEL, Slate, Tunnel, valid_key};
use crate::standby::Result;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const PENDING: &str = "/var/lock/wg-selector-fixed.pending";
const SELECT_LIMIT: Duration = Duration::from_secs(35);
const POLL_INTERVAL: Duration = Duration::from_millis(500);

// Status and timers in get_tunnel are transient. Require the protected All
// Clients rule and expose the stable, non-secret selection fields only.
const SELECT_QUERY: &str = r#"
def positive_id:
    (type == "number" or type == "string") and
    (tostring | explode | length > 0 and .[0] >= 49 and .[0] <= 57 and
        all(.[]; . >= 48 and . <= 57));
select(length == 1) | .[0] |
select(type == "object" and .id == 1 and (has("error") | not)) |
.result | select(type == "object") |
select((if has("err_code") then .err_code else 0 end) as $code | $code == 0 or $code == "0") |
select((.default_tunnels | type == "array" and length == 1)
    and .default_tunnels[0].via.via == "novpn" and .default_tunnels[0].enabled == false) |
.tunnels | select(type == "array" and all(.[];
    type == "object" and (.enabled | type == "boolean") and (.tunnel_id | positive_id))) |
select((map(.tunnel_id | tostring) | unique | length) == length) |
[.[] | select(.enabled)] | select(length == 1) | .[0] |
select(.from.type == "default" and .to.type == "default"
    and .enabled == true and .killswitch == true and .via.type == "wireguard"
    and (.via.configs | type == "array" and length == 1)) |
.via.configs[0] as $config |
select(($config.id_list | type == "array" and length > 0 and all(.[]; positive_id))
    and ($config.id_list | map(tostring) | unique | length) == ($config.id_list | length)) |
[.tunnel_id, .via.via, $config.group_id, ($config.id_list | join(" ")),
    true, true, false] | @tsv
"#;

const ACK_QUERY: &str = r#"
select(length == 1) | .[0] |
select(type == "object" and .id == 1 and (has("error") | not)) |
.result | select(type == "object") |
select((if has("err_code") then .err_code else 0 end) as $code | $code == 0 or $code == "0") |
.tunnel_id | select(type == "number" or type == "string")
"#;

unsafe extern "C" {
    fn geteuid() -> u32;
}

fn locked_slate() -> Result<Slate> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { geteuid() } != 0 {
        return Err("Stock fixed-profile selection requires local root".into());
    }
    Slate::lock()
}

pub(crate) fn select(peer: u32, address: Ipv4Addr) -> Result<u8> {
    let mut slate = locked_slate()?;
    slate.deadline = Instant::now() + SELECT_LIMIT;
    let report = select_with(&slate, Path::new(PENDING), peer, address, slate.deadline)?;
    println!("{}", report.json());
    Ok(if report.pending.is_some() {
        4
    } else if report.router_exit.is_some() {
        0
    } else {
        3
    })
}

pub(crate) fn reconcile() -> Result<u8> {
    let slate = locked_slate()?;
    let path = Path::new(PENDING);
    let pending = if let Some(previous) = Pending::read(path)? {
        reconcile_pending(&slate, path, &slate.selection()?, previous)?
    } else {
        None
    };
    let peer = pending.map_or("null".into(), |peer| peer.to_string());
    println!(r#"{{"pending_peer":{peer}}}"#);
    Ok(if pending.is_some() { 4 } else { 0 })
}

pub(crate) fn ensure_idle() -> Result<()> {
    match Pending::read(Path::new(PENDING))? {
        Some(_) => Err("Reconcile the pending fixed-profile switch before rotating standby".into()),
        None => Ok(()),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Pending {
    tunnel: u32,
    group: u32,
    interface: String,
    peer: u32,
    identity: Identity,
}

impl Pending {
    fn new(tunnel: &Tunnel, peer: u32, identity: Identity) -> Self {
        Self {
            tunnel: tunnel.id,
            group: tunnel.group,
            interface: tunnel.interface.clone(),
            peer,
            identity,
        }
    }

    fn same_tunnel(&self, tunnel: &Tunnel) -> bool {
        self.tunnel == tunnel.id && self.group == tunnel.group
    }

    fn read(path: &Path) -> Result<Option<Self>> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("Could not open pending stock switch: {error}")),
        };
        let mut value = String::new();
        file.take(129)
            .read_to_string(&mut value)
            .map_err(|error| format!("Could not read pending stock switch: {error}"))?;
        let [tunnel, group, interface, peer, key, endpoint]: [&str; 6] = value
            .strip_suffix('\n')
            .and_then(|line| {
                line.split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    .try_into()
                    .ok()
            })
            .ok_or("Malformed pending stock switch")?;
        Ok(Some(Self {
            tunnel: tunnel.parse().map_err(|_| "Invalid pending tunnel ID")?,
            group: group.parse().map_err(|_| "Invalid pending group ID")?,
            interface: interface.into(),
            peer: peer.parse().map_err(|_| "Invalid pending peer ID")?,
            identity: Identity {
                key: key.into(),
                endpoint: endpoint
                    .parse()
                    .map_err(|_| "Invalid pending peer endpoint")?,
            },
        }))
    }

    fn write(&self, path: &Path) -> Result<()> {
        // Record intent before sending the HTTP request. The OpenWrt lock
        // directory persists across controller processes for this router boot.
        let staging = path.with_extension("staging");
        match fs::remove_file(&staging) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "Could not clear interrupted stock switch staging: {error}"
                ));
            }
        }
        let mut file = OpenOptions::new()
            .mode(0o600)
            .create_new(true)
            .write(true)
            .open(&staging)
            .map_err(|error| format!("Could not reserve pending stock switch: {error}"))?;
        writeln!(
            file,
            "{} {} {} {} {} {}",
            self.tunnel,
            self.group,
            self.interface,
            self.peer,
            self.identity.key,
            self.identity.endpoint
        )
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(staging, path))
        .map_err(|error| format!("Could not record pending stock switch: {error}"))
    }

    fn clear(path: &Path) -> Result<()> {
        fs::remove_file(path)
            .map_err(|error| format!("Could not clear pending stock switch: {error}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Identity {
    key: String,
    endpoint: SocketAddrV4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receipt {
    NotSent,
    Acknowledged(Duration),
    Uncertain,
}

#[derive(Debug)]
struct Report {
    requested: u32,
    receipt: Receipt,
    saved: Option<Vec<u32>>,
    live_endpoint: Option<SocketAddrV4>,
    handshake: bool,
    router_exit: Option<Ipv4Addr>,
    pending: Option<u32>,
}

impl Report {
    fn json(&self) -> String {
        let (rpc, ack_ms) = match self.receipt {
            Receipt::NotSent => ("not-sent", "null".into()),
            Receipt::Acknowledged(elapsed) => ("acknowledged", elapsed.as_millis().to_string()),
            Receipt::Uncertain => ("uncertain", "null".into()),
        };
        let peer = self
            .live_endpoint
            .map_or("null".into(), |_| self.requested.to_string());
        let endpoint = self
            .live_endpoint
            .map_or("null".into(), |ep| format!("\"{ep}\""));
        let exit = self
            .router_exit
            .map_or("null".into(), |ip| format!("\"{ip}\""));
        let pending = self.pending.map_or("null".into(), |id| id.to_string());
        let saved = self
            .saved
            .as_ref()
            .map_or("null".into(), |peers| format!("{peers:?}"));
        format!(
            concat!(
                r#"{{"requested_peer":{},"rpc":"{}","ack_ms":{},"saved_order":{},"live_peer":{},"endpoint":{},"handshake_seen":{},"router_exit":{},"lan_path":"unverified","pending_peer":{}}}"#
            ),
            self.requested, rpc, ack_ms, saved, peer, endpoint, self.handshake, exit, pending
        )
    }
}

trait Router {
    fn selection(&self) -> Result<Tunnel>;
    fn identity(&self, tunnel: &Tunnel, peer: u32) -> Result<Identity>;
    fn apply(&self, tunnel: &Tunnel, peer: u32) -> Receipt;
    fn live(&self, tunnel: &Tunnel, expected: &Identity) -> Option<bool>;
    fn uplinks(&self) -> Result<String>;
    fn bound_exit(&self, tunnel: &Tunnel, address: Ipv4Addr) -> Option<Ipv4Addr>;
}

fn reconcile_pending(
    router: &impl Router,
    path: &Path,
    baseline: &Tunnel,
    previous: Pending,
) -> Result<Option<u32>> {
    // The client may lose the response while the firmware still applies the
    // write. Only positive readback of the requested state clears the record.
    if !previous.same_tunnel(baseline)
        || baseline.peers != [previous.peer]
        || router.identity(baseline, previous.peer).ok().as_ref() != Some(&previous.identity)
        || router.live(baseline, &previous.identity).is_none()
    {
        return Ok(Some(previous.peer));
    }
    Pending::clear(path)?;
    Ok(None)
}

fn select_with(
    router: &impl Router,
    path: &Path,
    peer: u32,
    address: Ipv4Addr,
    deadline: Instant,
) -> Result<Report> {
    let baseline = router.selection()?;
    let mut report = Report {
        requested: peer,
        receipt: Receipt::NotSent,
        saved: Some(baseline.peers.clone()),
        live_endpoint: None,
        handshake: false,
        router_exit: None,
        pending: None,
    };
    if let Some(previous) = Pending::read(path)?
        && let Some(peer) = reconcile_pending(router, path, &baseline, previous)?
    {
        report.pending = Some(peer);
        return Ok(report);
    }

    let desired = Pending::new(&baseline, peer, router.identity(&baseline, peer)?);
    let expected = &desired.identity;
    let uplinks = router.uplinks()?;
    if uplinks.trim().is_empty() {
        return Err("No active IPv4 uplink".into());
    }
    if baseline.peers != [peer] {
        // Recheck after loading the profile. The in-process lock serializes
        // selector writes, while Dashboard changes remain external to it.
        let current = router.selection()?;
        if !desired.same_tunnel(&current)
            || desired.interface != current.interface
            || current.peers != baseline.peers
            || router.uplinks()? != uplinks
        {
            return Err(
                "Stock policy, saved order, or IPv4 uplink changed before selection".into(),
            );
        }
        if Instant::now() >= deadline {
            return Err("Fixed-profile preflight exhausted the selection deadline".into());
        }
        desired.write(path)?;
        report.pending = Some(peer);
        report.receipt = router.apply(&baseline, peer);
    }

    loop {
        report.saved = None;
        report.live_endpoint = None;
        report.handshake = false;
        if let Ok(current) = router.selection()
            && desired.same_tunnel(&current)
        {
            report.saved = Some(current.peers.clone());
            if current.peers == [peer]
                && let Some(handshake) = router.live(&current, expected)
            {
                report.live_endpoint = Some(expected.endpoint);
                report.handshake = handshake;
                if report.pending.is_some() {
                    // A saved and live singleton proves the selection applied,
                    // even if the endpoint cannot currently exchange traffic.
                    Pending::clear(path)?;
                    report.pending = None;
                }
                if router.uplinks().as_deref() != Ok(uplinks.as_str()) {
                    return Ok(report);
                }

                // Generate traffic even with no handshake so WireGuard can
                // reconnect the lone selected peer using its normal retry logic.
                if let Some(exit) = router.bound_exit(&current, address) {
                    let after = router
                        .selection()
                        .ok()
                        .filter(|tunnel| desired.same_tunnel(tunnel));
                    report.saved = after.as_ref().map(|tunnel| tunnel.peers.clone());
                    let confirmed = after
                        .as_ref()
                        .filter(|tunnel| {
                            tunnel.peers == [peer] && tunnel.interface == current.interface
                        })
                        .and_then(|tunnel| router.live(tunnel, expected));
                    report.live_endpoint = confirmed.map(|_| expected.endpoint);
                    report.handshake = confirmed == Some(true);
                    if report.handshake
                        && router.uplinks().as_deref() == Ok(uplinks.as_str())
                        && Instant::now() < deadline
                    {
                        report.router_exit = Some(exit);
                        return Ok(report);
                    }
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(report);
        }
        thread::sleep(POLL_INTERVAL.min(remaining));
    }
}

impl Router for Slate {
    fn selection(&self) -> Result<Tunnel> {
        let response = self.rpc(GET_TUNNEL)?;
        let fields = self.run("jq", &["-ers", SELECT_QUERY], Some(&response))
            .map_err(|_| "Fixed selection requires one enabled All Clients WireGuard tunnel with both kill switches")?;
        let tunnel = Tunnel::parse(fields.trim_end())?;
        if tunnel.id == 0 || tunnel.group == 0 {
            return Err("Invalid stock tunnel or profile group ID".into());
        }
        self.check_saved_tunnel(&tunnel)?;
        Ok(tunnel)
    }

    fn identity(&self, tunnel: &Tunnel, peer: u32) -> Result<Identity> {
        let profiles = self.profiles()?;
        let profile = profiles.peer(tunnel, peer)?;
        let key = profile.field("public_key");
        let endpoint = profile
            .field("end_point")
            .parse::<SocketAddrV4>()
            .ok()
            .filter(|ep| ep.port() > 0 && !ep.ip().is_unspecified())
            .ok_or("The requested peer needs a valid IPv4 WireGuard endpoint")?;
        if !valid_key(key) {
            return Err("The requested peer lacks a valid WireGuard public key".into());
        }
        Ok(Identity {
            key: key.into(),
            endpoint,
        })
    }

    fn apply(&self, tunnel: &Tunnel, peer: u32) -> Receipt {
        let request = set_tunnel_request(tunnel, peer);
        let started = Instant::now();
        let Ok(response) = self.rpc(&request) else {
            return Receipt::Uncertain;
        };
        let elapsed = started.elapsed();
        match self
            .run("jq", &["-ers", ACK_QUERY], Some(&response))
            .ok()
            .and_then(|id| id.trim().parse::<u32>().ok())
        {
            Some(id) if id == tunnel.id => Receipt::Acknowledged(elapsed),
            _ => Receipt::Uncertain,
        }
    }

    fn live(&self, tunnel: &Tunnel, expected: &Identity) -> Option<bool> {
        let endpoint = self
            .run("wg", &["show", &tunnel.interface, "endpoints"], None)
            .ok()?;
        let mut fields = endpoint.split_whitespace();
        if fields.next()? != expected.key
            || fields.next()?.parse::<SocketAddrV4>().ok()? != expected.endpoint
            || fields.next().is_some()
        {
            return None;
        }
        let times = self
            .run(
                "wg",
                &["show", &tunnel.interface, "latest-handshakes"],
                None,
            )
            .ok()?;
        let mut fields = times.split_whitespace();
        if fields.next()? != expected.key {
            return None;
        }
        let time = fields.next()?.parse::<u64>().ok()?;
        fields.next().is_none().then_some(time > 0)
    }

    fn uplinks(&self) -> Result<String> {
        self.uplinks()
    }

    fn bound_exit(&self, tunnel: &Tunnel, address: Ipv4Addr) -> Option<Ipv4Addr> {
        let interface = format!("if!{}", tunnel.interface);
        let resolve = format!("{EXIT_HOST}:443:{address}");
        self.run(
            "curl",
            &[
                "-q",
                "-4fsS",
                "--noproxy",
                "*",
                "--max-time",
                "1.8",
                "--max-filesize",
                "128",
                "--interface",
                &interface,
                "--resolve",
                &resolve,
                EXIT_URL,
            ],
            None,
        )
        .ok()?
        .trim()
        .parse()
        .ok()
    }
}

fn set_tunnel_request(tunnel: &Tunnel, peer: u32) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["","vpn-client","set_tunnel",{{"enabled":true,"tunnel_id":{},"via":{{"type":"wireguard","configs":[{{"group_id":{},"id_list":[{peer}]}}]}}}}]}}"#,
        tunnel.id, tunnel.group
    )
}

#[cfg(test)]
mod tests;
