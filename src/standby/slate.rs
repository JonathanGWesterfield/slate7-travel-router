use super::{Observation, Position, Result, Router, command};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

pub(crate) mod fixed;

const GET_TUNNEL: &str =
    r#"{"jsonrpc":"2.0","id":1,"method":"call","params":["","vpn-client","get_tunnel",{}]}"#;
const EXIT_HOST: &str = "api.ipify.org";
const EXIT_URL: &str = "https://api.ipify.org/";
const COMMAND_LIMIT: Duration = Duration::from_secs(2);
const ROTATION_LIMIT: Duration = Duration::from_secs(22);
const VERIFICATION_AND_RECOVERY_BUDGET: Duration = Duration::from_secs(14);

// Project the stable Dashboard policy along with one typed row per tunnel.
// Status fields in the firmware response can change during a handshake.
const DASHBOARD_QUERY: &str = r#"
select(.id == 1 and (has("error") | not)) | .result |
select((if has("err_code") then .err_code else 0 end) as $code | $code == 0 or $code == "0") |
select((.tunnels | type == "array" and length == 2)
    and (.default_tunnels | type == "array" and length == 1)
    and .default_tunnels[0].via.via == "novpn"
    and (.default_tunnels[0].enabled | type == "boolean")) |
{tunnels: [.tunnels[] | {tunnel_id, enabled, killswitch, from, to, options,
    via: (.via | {type, via, configs})}],
 default: (.default_tunnels[0] | {enabled, from, to, via})} |
., (.default.enabled == false),
(.tunnels[] |
    select(.via.type == "wireguard" and (.via.configs | type == "array" and length == 1)
        and (.via.configs[0].id_list | type == "array" and length > 0)) |
    [.tunnel_id, .via.via, .via.configs[0].group_id, (.via.configs[0].id_list | join(" ")),
     (.from.type == "default"),
     (.enabled == true and .killswitch == true and .to.type == "default"),
     (.from.type == "mac" and (.from.mac_list | type == "array" and length > 0 and
         all(.[]; type == "string" and test("^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$"))))] | @tsv)
"#;

pub(super) struct Slate {
    deadline: Instant,
    _lock: Option<File>,
}

impl Slate {
    pub(super) fn new() -> Self {
        Self {
            deadline: Instant::now() + ROTATION_LIMIT,
            _lock: None,
        }
    }

    pub(super) fn lock() -> Result<Self> {
        let lock = rotation_lock(Path::new("/var/lock/wg-selector.lock"))?;
        Ok(Self {
            _lock: Some(lock),
            ..Self::new()
        })
    }

    pub(super) fn print_status(&self) -> Result<()> {
        let dashboard = self.dashboard()?;
        self.check_saved(&dashboard)?;
        let profiles = self.profiles()?;
        let primary = self.live_peer(&profiles, &dashboard.primary)?;
        let standby = self.live_peer(&profiles, &dashboard.standby)?;
        println!("{}", dashboard.status(primary, standby));
        Ok(())
    }

    fn run(&self, program: &str, args: &[&str], input: Option<&str>) -> Result<String> {
        self.command(program, args, input)
            .map_err(|error| error.message(program))
    }

    fn command(
        &self,
        program: &str,
        args: &[&str],
        input: Option<&str>,
    ) -> std::result::Result<String, command::Error> {
        command::run(
            program,
            args,
            input,
            self.deadline.min(Instant::now() + COMMAND_LIMIT),
        )
    }

    fn dashboard(&self) -> Result<Dashboard> {
        let response = self.rpc(GET_TUNNEL)?;
        let policy = self.run("jq", &["-ercS", DASHBOARD_QUERY], Some(&response))?;
        Dashboard::parse(&policy)
    }

    fn rpc(&self, request: &str) -> Result<String> {
        self.run(
            "curl",
            &[
                "-q",
                "-fsS",
                "--noproxy",
                "*",
                "--max-time",
                "1.8",
                "-H",
                "glinet: 1",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                "http://127.0.0.1/rpc",
            ],
            Some(request),
        )
    }

    fn check_saved(&self, dashboard: &Dashboard) -> Result<()> {
        for tunnel in [&dashboard.primary, &dashboard.standby] {
            self.check_saved_tunnel(tunnel)?;
        }
        Ok(())
    }

    fn check_saved_tunnel(&self, tunnel: &Tunnel) -> Result<()> {
        let prefix = format!("{}_", tunnel.group);
        let rows = self.run(
            "cat",
            &[&format!("/etc/vpn_profiles.d/profile{}", tunnel.id)],
            None,
        )?;
        let peers = rows.split_whitespace().map(|row| {
            row.strip_prefix(&prefix)
                .and_then(|value| value.parse::<u32>().ok())
        });
        if peers.eq(tunnel.peers.iter().copied().map(Some)) {
            Ok(())
        } else {
            Err(format!(
                "Dashboard and saved profile list disagree for tunnel {}",
                tunnel.id
            ))
        }
    }

    fn check_network_config(&self, tunnel: &Tunnel) -> Result<()> {
        let field = format!("network.{}.config", tunnel.interface);
        let config = self.run("uci", &["-q", "get", &field], None)?;
        if config.trim() != format!("peer_{}", tunnel.saved_peer()) {
            return Err(format!(
                "Network configuration and saved peer disagree for tunnel {}",
                tunnel.id
            ));
        }
        Ok(())
    }

    fn profiles(&self) -> Result<Profiles> {
        let values = self.run("uci", &["-q", "show", "wireguard"], None)?;
        Ok(Profiles::parse(&values))
    }

    fn live_peer(&self, profiles: &Profiles, tunnel: &Tunnel) -> Result<u32> {
        let keys = self
            .run("wg", &["show", &tunnel.interface, "peers"], None)
            .map_err(|error| format!("Could not read live tunnel {}: {error}", tunnel.id))?;
        profiles.identify(tunnel, keys.trim())
    }

    fn runtime(&self, tunnel: &Tunnel) -> Result<Runtime> {
        Runtime::parse(&self.run("wg", &["showconf", &tunnel.interface], None)?)
    }

    fn uplinks(&self) -> Result<String> {
        self.run(
            "ip",
            &["-4", "route", "show", "table", "main", "default"],
            None,
        )
    }

    fn probe_address(&self) -> Result<Ipv4Addr> {
        let answer = self.run("nslookup", &["-type=A", EXIT_HOST, "127.0.0.1"], None)?;
        // BusyBox prints the resolver address before the answer.
        answer
            .lines()
            .skip_while(|line| line.strip_prefix("Name:").map(str::trim) != Some(EXIT_HOST))
            .filter_map(|line| line.strip_prefix("Address:")?.trim().parse().ok())
            .next()
            .ok_or_else(|| {
                "Could not resolve the IPv4 exit probe through the router resolver".into()
            })
    }
}

fn rotation_lock(path: &Path) -> Result<File> {
    // All selector processes lock the same inode, including lab-staged builds.
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("Could not open the standby rotation lock: {error}"))?;
    lock.try_lock()
        .map_err(|error| format!("Could not lock standby rotation: {error}"))?;
    Ok(lock)
}

impl Router for Slate {
    type Plan = Plan;

    fn prepare(&mut self, peer: u32) -> Result<(Plan, Position)> {
        let policy = self.dashboard()?;
        if !policy.protected
            || !policy.primary.protected
            || !policy.standby.protected
            || !policy.standby.mac_scope
            || !policy.standby_first
            || policy.primary.peers.len() != 1
            || policy.standby.peers.len() != 1
        {
            return Err("Rotation requires two protected, pinned tunnels with the MAC-scoped standby above the All Clients primary".into());
        }
        self.check_saved(&policy)?;
        self.check_network_config(&policy.standby)?;
        self.check_network_config(&policy.primary)?;
        let profiles = self.profiles()?;
        let uplinks = self.uplinks()?;
        if uplinks.trim().is_empty() {
            return Err("No active IPv4 uplink".into());
        }

        let primary = self.runtime(&policy.primary)?;
        let primary_id = profiles.identify(&policy.primary, &primary.peer["PublicKey"])?;
        if primary_id != policy.primary.saved_peer() {
            return Err("The primary is running a different peer from its saved assignment".into());
        }
        let primary_identity = self.run(
            "wg",
            &["show", &policy.primary.interface, "public-key"],
            None,
        )?;
        let primary_identity = primary_identity.trim();
        if !valid_key(primary_identity) {
            return Err("The primary WireGuard identity is unavailable".into());
        }

        let previous = self.runtime(&policy.standby)?;
        let previous_id = profiles.identify(&policy.standby, &previous.peer["PublicKey"])?;
        let saved = profiles.peer(&policy.standby, policy.standby.saved_peer())?;
        let incumbent = profiles.peer(&policy.standby, previous_id)?;
        let candidate = profiles.peer(&policy.standby, peer)?;
        saved.check_compatibility(&incumbent)?;
        saved.check_compatibility(&candidate)?;
        let expected_previous = previous.with_profile(&incumbent)?;
        if expected_previous != previous {
            return Err("Live standby settings do not match the known standby profile".into());
        }
        let requested = previous.with_profile(&candidate)?;
        for runtime in [&previous, &requested] {
            let identity = self.run(
                "wg",
                &["pubkey"],
                Some(&format!("{}\n", runtime.interface["PrivateKey"])),
            )?;
            if !valid_key(identity.trim()) || identity.trim() == primary_identity {
                return Err(
                    "Standby credentials must be valid and distinct from the active primary".into(),
                );
            }
        }
        if profiles.identify(&policy.standby, &requested.peer["PublicKey"])? != peer {
            return Err("The requested peer is not uniquely assigned to the standby".into());
        }
        let target = if peer == previous_id {
            Position::Previous
        } else {
            Position::Candidate
        };
        let address = self.probe_address()?;
        Ok((
            Plan {
                policy,
                primary,
                previous,
                requested,
                uplinks,
                address,
            },
            target,
        ))
    }

    fn inspect(&mut self, plan: &Plan) -> Result<Observation> {
        let policy = self.dashboard()?;
        if policy.fingerprint != plan.policy.fingerprint {
            return Err("Dashboard policy changed during standby rotation".into());
        }
        self.check_saved(&policy)?;
        self.check_network_config(&policy.standby)?;
        self.check_network_config(&policy.primary)?;
        if self.runtime(&policy.primary)? != plan.primary {
            return Err("Primary WireGuard settings changed during standby rotation".into());
        }
        let runtime = self.runtime(&policy.standby)?;
        let live = if runtime == plan.previous {
            Position::Previous
        } else if runtime == plan.requested {
            Position::Candidate
        } else {
            return Err("Standby readback does not match either known configuration".into());
        };
        Ok(Observation {
            live,
            same_uplink: self.uplinks()? == plan.uplinks,
        })
    }

    fn write(&mut self, plan: &Plan, target: Position) -> Result<()> {
        if target == Position::Candidate
            && self.deadline.saturating_duration_since(Instant::now())
                < VERIFICATION_AND_RECOVERY_BUDGET
        {
            return Err(
                "Standby preflight left insufficient time for verification and recovery".into(),
            );
        }
        let runtime = match target {
            Position::Previous => &plan.previous,
            Position::Candidate => &plan.requested,
        };
        self.run(
            "wg",
            &[
                "syncconf",
                &plan.policy.standby.interface,
                "/proc/self/fd/0",
            ],
            Some(&runtime.config()),
        )?;
        Ok(())
    }

    fn probe(&mut self, plan: &Plan) -> Result<Option<Ipv4Addr>> {
        let interface = format!("if!{}", plan.policy.standby.interface);
        let resolve = format!("{EXIT_HOST}:443:{}", plan.address);
        for _ in 0..2 {
            let result = self.command(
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
            );
            match result {
                Ok(answer) => {
                    if let Ok(exit) = answer.trim().parse() {
                        return Ok(Some(exit));
                    }
                }
                Err(command::Error::Failed | command::Error::TimedOut) => {}
                Err(error) => return Err(error.message("curl")),
            }
        }
        Ok(None)
    }
}

pub(super) struct Plan {
    policy: Dashboard,
    primary: Runtime,
    previous: Runtime,
    requested: Runtime,
    uplinks: String,
    address: Ipv4Addr,
}

struct Dashboard {
    fingerprint: String,
    primary: Tunnel,
    standby: Tunnel,
    protected: bool,
    standby_first: bool,
}

impl Dashboard {
    fn parse(value: &str) -> Result<Self> {
        let [fingerprint, protected, first, second]: [&str; 4] = value
            .lines()
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| "Unexpected Dashboard tunnel list")?;
        let (first, second) = (Tunnel::parse(first)?, Tunnel::parse(second)?);
        if first.all_clients == second.all_clients
            || first.id == second.id
            || first.interface == second.interface
        {
            return Err("Could not identify distinct primary and standby WireGuard tunnels".into());
        }
        let standby_first = !first.all_clients;
        let (primary, standby) = if standby_first {
            (second, first)
        } else {
            (first, second)
        };
        Ok(Self {
            fingerprint: fingerprint.into(),
            primary,
            standby,
            protected: protected == "true",
            standby_first,
        })
    }

    fn status(&self, primary: u32, standby: u32) -> String {
        format!(
            r#"{{"primary":{},"standby":{}}}"#,
            self.primary.status(primary),
            self.standby.status(standby)
        )
    }
}

struct Tunnel {
    id: u32,
    interface: String,
    group: u32,
    peers: Vec<u32>,
    all_clients: bool,
    protected: bool,
    mac_scope: bool,
}

impl Tunnel {
    fn parse(value: &str) -> Result<Self> {
        let [
            id,
            interface,
            group,
            peers,
            all_clients,
            protected,
            mac_scope,
        ]: [&str; 7] = value
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| "Unexpected Dashboard tunnel fields")?;
        let peer_ids: Vec<u32> = peers
            .split_whitespace()
            .map(str::parse)
            .collect::<std::result::Result<_, _>>()
            .map_err(|_| "Invalid saved peer ID")?;
        if peer_ids.is_empty()
            || peer_ids.contains(&0)
            || !interface
                .strip_prefix("wgclient")
                .is_some_and(|suffix| suffix.bytes().all(|byte| byte.is_ascii_digit()))
            || interface.len() > 15
        {
            return Err("Invalid Dashboard WireGuard interface or saved peer list".into());
        }
        Ok(Self {
            id: id.parse().map_err(|_| "Invalid Dashboard tunnel ID")?,
            interface: interface.into(),
            group: group.parse().map_err(|_| "Invalid Dashboard group ID")?,
            peers: peer_ids,
            all_clients: all_clients == "true",
            protected: protected == "true",
            mac_scope: mac_scope == "true",
        })
    }

    fn saved_peer(&self) -> u32 {
        self.peers[0]
    }

    fn status(&self, live: u32) -> String {
        format!(
            r#"{{"tunnel_id":{},"saved_peer":{},"live_peer":{live},"interface":"{}"}}"#,
            self.id,
            self.saved_peer(),
            self.interface
        )
    }
}

type Fields = BTreeMap<String, String>;

#[derive(Default)]
struct Profiles {
    peers: BTreeMap<u32, Fields>,
    groups: BTreeMap<u32, Fields>,
}

impl Profiles {
    fn parse(values: &str) -> Self {
        let mut profiles = Self::default();
        for line in values.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let Some((section, field)) = key
                .strip_prefix("wireguard.")
                .and_then(|key| key.split_once('.'))
            else {
                continue;
            };
            let (table, id) = if let Some(id) = section.strip_prefix("peer_") {
                (&mut profiles.peers, id)
            } else if let Some(id) = section.strip_prefix("group_") {
                (&mut profiles.groups, id)
            } else {
                continue;
            };
            if let Ok(id) = id.parse() {
                // UCI's scalar form is single quoted. List fields retain their
                // quoted representation for the compatibility comparison.
                let value = value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
                    .unwrap_or(value);
                table
                    .entry(id)
                    .or_default()
                    .insert(field.into(), value.into());
            }
        }
        profiles
    }

    fn peer(&self, tunnel: &Tunnel, id: u32) -> Result<Profile<'_>> {
        let fields = self
            .peers
            .get(&id)
            .filter(|fields| {
                fields.get("group_id").and_then(|group| group.parse().ok()) == Some(tunnel.group)
            })
            .ok_or_else(|| {
                format!("Peer {id} is outside the tunnel's saved WireGuard profile group")
            })?;
        Ok(Profile {
            fields,
            group: self.groups.get(&tunnel.group),
        })
    }

    fn identify(&self, tunnel: &Tunnel, public_key: &str) -> Result<u32> {
        if valid_key(public_key) {
            let mut peers = self.peers.keys().copied().filter(|id| {
                self.peer(tunnel, *id)
                    .is_ok_and(|profile| profile.field("public_key") == public_key)
            });
            if let (Some(id), None) = (peers.next(), peers.next()) {
                return Ok(id);
            }
        }
        Err(format!(
            "Could not identify a single known live peer for tunnel {}",
            tunnel.id
        ))
    }
}

struct Profile<'a> {
    fields: &'a Fields,
    group: Option<&'a Fields>,
}

impl Profile<'_> {
    fn field(&self, name: &str) -> &str {
        self.fields.get(name).map_or("", String::as_str)
    }

    fn effective(&self, name: &str) -> &str {
        let value = self.field(name);
        if value.is_empty()
            && let Some(group) = self.group
        {
            return group.get(name).map_or("", String::as_str);
        }
        value
    }

    fn check_compatibility(&self, other: &Self) -> Result<()> {
        for field in ["address_v4", "address_v6", "dns"] {
            if self.effective(field) != other.effective(field) {
                return Err(format!("Standby profiles differ in {field}"));
            }
        }
        for field in [
            "allowed_ips",
            "route_allowed_ips",
            "nohostroute",
            "mtu",
            "fwmark",
            "type",
            "listen_port",
        ] {
            if self.field(field) != other.field(field) {
                return Err(format!("Standby profiles differ in {field}"));
            }
        }
        Ok(())
    }
}

fn valid_key(value: &str) -> bool {
    value.strip_suffix('=').is_some_and(|key| {
        key.len() == 43
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(&byte))
            && key != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    })
}

#[derive(Clone, PartialEq, Eq)]
struct Runtime {
    interface: Fields,
    peer: Fields,
}

impl Runtime {
    fn parse(config: &str) -> Result<Self> {
        fn fields(config: &str, allowed: &[&str]) -> Result<Fields> {
            let mut fields = Fields::new();
            for line in config.lines().filter(|line| !line.trim().is_empty()) {
                let (name, value) = line
                    .split_once(" = ")
                    .ok_or("Unexpected WireGuard runtime field")?;
                if !allowed.contains(&name)
                    || value.is_empty()
                    || fields.insert(name.into(), value.into()).is_some()
                {
                    return Err("Unexpected WireGuard runtime fields or multiple peers".into());
                }
            }
            Ok(fields)
        }
        let (interface, peer) = config
            .strip_prefix("[Interface]\n")
            .and_then(|sections| sections.split_once("\n[Peer]\n"))
            .ok_or("Expected a single live WireGuard peer")?;
        let interface = fields(interface, &["PrivateKey", "ListenPort", "FwMark"])?;
        let peer = fields(
            peer,
            &[
                "PublicKey",
                "PresharedKey",
                "Endpoint",
                "AllowedIPs",
                "PersistentKeepalive",
            ],
        )?;
        if !interface
            .get("PrivateKey")
            .is_some_and(|key| valid_key(key))
            || !peer.get("PublicKey").is_some_and(|key| valid_key(key))
            || !peer.contains_key("AllowedIPs")
        {
            return Err("WireGuard runtime is missing required settings".into());
        }
        Ok(Self { interface, peer })
    }

    fn with_profile(&self, profile: &Profile<'_>) -> Result<Self> {
        let mut runtime = self.clone();
        let private = profile.effective("private_key");
        let public = profile.field("public_key");
        let endpoint: SocketAddrV4 = profile
            .field("end_point")
            .parse()
            .map_err(|_| "Standby profile requires a numeric IPv4 endpoint")?;
        let allowed = profile.field("allowed_ips");
        let keepalive = match profile.field("persistent_keepalive") {
            "" => 25,
            value => value
                .parse::<u16>()
                .map_err(|_| "Invalid WireGuard keepalive setting")?,
        };
        if !valid_key(private)
            || !valid_key(public)
            || endpoint.port() == 0
            || allowed.is_empty()
            || !allowed
                .split(',')
                .map(str::trim)
                .eq(self.peer["AllowedIPs"].split(',').map(str::trim))
        {
            return Err(
                "Standby profile does not match the live WireGuard interface settings".into(),
            );
        }
        runtime
            .interface
            .insert("PrivateKey".into(), private.into());
        runtime.peer.insert("PublicKey".into(), public.into());
        runtime.peer.insert("Endpoint".into(), endpoint.to_string());
        runtime.peer.remove("PresharedKey");
        let shared = profile.field("preshared_key");
        if !shared.is_empty() && profile.field("presharedkey_enable") != "0" {
            if !valid_key(shared) {
                return Err("Invalid WireGuard preshared key".into());
            }
            runtime.peer.insert("PresharedKey".into(), shared.into());
        }
        runtime.peer.remove("PersistentKeepalive");
        if keepalive != 0 {
            runtime
                .peer
                .insert("PersistentKeepalive".into(), keepalive.to_string());
        }
        Ok(runtime)
    }

    fn config(&self) -> String {
        let mut config = String::new();
        for (section, fields) in [("Interface", &self.interface), ("Peer", &self.peer)] {
            config.push_str(&format!("[{section}]\n"));
            for (name, value) in fields {
                config.push_str(&format!("{name} = {value}\n"));
            }
            config.push('\n');
        }
        config
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic public keys for mapping fixtures.
    const PRIMARY: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";
    const SAVED: &str = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=";
    const CANDIDATE: &str = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA=";

    #[test]
    fn status_maps_kernel_peer_keys_independently_of_saved_profiles() {
        let dashboard = Dashboard::parse(concat!(
            "{}\ntrue\n",
            "4127\twgclient2\t834\t2001\tfalse\ttrue\ttrue\n",
            "9007\twgclient1\t834\t2004\ttrue\ttrue\tfalse\n",
        ))
        .unwrap();
        let profiles = Profiles::parse(&format!(
            "wireguard.peer_2001.group_id='834'\nwireguard.peer_2001.public_key='{SAVED}'\n\
             wireguard.peer_2003.group_id='834'\nwireguard.peer_2003.public_key='{CANDIDATE}'\n\
             wireguard.peer_2004.group_id='834'\nwireguard.peer_2004.public_key='{PRIMARY}'\n",
        ));
        let primary = profiles.identify(&dashboard.primary, PRIMARY).unwrap();
        let standby = profiles.identify(&dashboard.standby, SAVED).unwrap();
        assert_eq!(
            dashboard.status(primary, standby),
            concat!(
                r#"{"primary":{"tunnel_id":9007,"saved_peer":2004,"live_peer":2004,"interface":"wgclient1"},"#,
                r#""standby":{"tunnel_id":4127,"saved_peer":2001,"live_peer":2001,"interface":"wgclient2"}}"#,
            )
        );
        let standby = profiles.identify(&dashboard.standby, CANDIDATE).unwrap();
        assert_eq!(
            dashboard.status(primary, standby),
            concat!(
                r#"{"primary":{"tunnel_id":9007,"saved_peer":2004,"live_peer":2004,"interface":"wgclient1"},"#,
                r#""standby":{"tunnel_id":4127,"saved_peer":2001,"live_peer":2003,"interface":"wgclient2"}}"#,
            )
        );
    }

    #[test]
    fn profile_compatibility_accepts_inherited_fields_and_rejects_route_changes() {
        let group = Fields::from([("address_v4".into(), "10.2.0.2/32".into())]);
        let explicit = Fields::from([("address_v4".into(), "10.2.0.2/32".into())]);
        let profile = Profile {
            fields: &explicit,
            group: Some(&group),
        };
        let mut inherited = Fields::new();
        assert!(
            profile
                .check_compatibility(&Profile {
                    fields: &inherited,
                    group: Some(&group)
                })
                .is_ok()
        );
        inherited.insert("route_allowed_ips".into(), "1".into());
        assert_eq!(
            profile.check_compatibility(&Profile {
                fields: &inherited,
                group: Some(&group)
            }),
            Err("Standby profiles differ in route_allowed_ips".into()),
        );
    }

    #[test]
    fn runtime_swap_carries_forward_interface_and_allowed_ip_settings() {
        let live = Runtime::parse(&format!(
            "[Interface]\nPrivateKey = {PRIMARY}\nListenPort = 42000\nFwMark = 0x8000\n\n\
             [Peer]\nPublicKey = {SAVED}\nEndpoint = 192.0.2.10:51820\n\
             AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        ))
        .unwrap();
        let fields = Fields::from([
            ("private_key".into(), SAVED.into()),
            ("public_key".into(), CANDIDATE.into()),
            ("end_point".into(), "192.0.2.30:51820".into()),
            ("allowed_ips".into(), "0.0.0.0/0, ::/0".into()),
        ]);
        let next = live
            .with_profile(&Profile {
                fields: &fields,
                group: None,
            })
            .unwrap();
        assert_eq!(next.interface["FwMark"], live.interface["FwMark"]);
        assert_eq!(next.interface["ListenPort"], live.interface["ListenPort"]);
        assert_eq!(next.peer["AllowedIPs"], live.peer["AllowedIPs"]);
        assert_eq!(next.peer["PublicKey"], CANDIDATE);
        assert_eq!(next.peer["Endpoint"], "192.0.2.30:51820");
        assert!(Runtime::parse(&next.config()).is_ok_and(|config| config == next));
    }

    #[test]
    fn rotation_lock_excludes_a_competing_writer_until_reconciliation_finishes() {
        let lock_path =
            std::env::temp_dir().join(format!("wg-selector-test-{}.lock", std::process::id()));
        let lock = rotation_lock(&lock_path).unwrap();
        assert!(rotation_lock(&lock_path).is_err());
        drop(lock);
        // A concurrently spawned helper can briefly inherit the descriptor
        // until exec closes it. Allow that handoff without masking a stuck lock.
        let deadline = Instant::now() + Duration::from_secs(1);
        while rotation_lock(&lock_path).is_err() {
            assert!(Instant::now() < deadline, "rotation lock was not released");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::remove_file(lock_path).unwrap();
    }
}
