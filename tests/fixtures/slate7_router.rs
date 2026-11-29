use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use wg_selector::selector::{
    Action, ActionFailure, CommandContext, CommandError, CommandRunner, Controller, Selection,
    State, TransitionError,
};

use super::process::{Helper, TempDirectory, terminate_at_deadline, wait_for};

const LAN_IP: &str = "10.90.0.1";
const UPSTREAM_IP: &str = "203.0.113.53";
const INVALID_UPSTREAM: &str = "203.0.113.54";
const ROUTER_DNS_PORT: &str = "5353";
const PROFILE: &str = "fixture-profile";
const DIRECT: PathRoute = PathRoute {
    interface: "slate-direct",
    router_ip: "192.0.2.1",
    peer_ip: "192.0.2.2",
    answer: "192.0.2.10",
};
const VPN: PathRoute = PathRoute {
    interface: "slate-vpn",
    router_ip: "198.51.100.1",
    peer_ip: "198.51.100.2",
    answer: "198.51.100.10",
};

#[derive(Clone, Copy)]
struct PathRoute {
    interface: &'static str,
    router_ip: &'static str,
    peer_ip: &'static str,
    answer: &'static str,
}

struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

static NEXT_QUERY: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone)]
struct Observer {
    lan: String,
    resolvers: PathBuf,
}

impl Observer {
    fn query(&self, server: &str, port: &str, domain: &str) -> Result<String, CommandError> {
        query(Some(&self.lan), server, port, domain)
    }

    fn assert_active(&self, route: PathRoute) {
        assert_eq!(self.forwarded().as_deref(), Some(route.answer));
        assert_eq!(self.resolved().as_deref(), Some(route.answer));
        assert_eq!(
            fs::read_to_string(&self.resolvers).unwrap(),
            format!("nameserver {UPSTREAM_IP}\n")
        );
    }

    fn assert_closed(&self) {
        assert_eq!(self.forwarded(), None);
        self.assert_empty_resolver();
    }

    fn assert_empty_resolver(&self) {
        assert_eq!(self.resolved(), None);
        assert!(fs::read(&self.resolvers).unwrap().is_empty());
        assert_eq!(
            self.query(LAN_IP, ROUTER_DNS_PORT, "local.test").unwrap(),
            LAN_IP,
            "the LAN resolver is alive after cleanup"
        );
    }

    fn forwarded(&self) -> Option<String> {
        self.query(UPSTREAM_IP, "53", "probe.test")
            .ok()
            .filter(|answer| !answer.is_empty())
    }

    fn resolved(&self) -> Option<String> {
        self.query(LAN_IP, ROUTER_DNS_PORT, "probe.test")
            .ok()
            .filter(|answer| !answer.is_empty())
    }
}

fn namespace_command(namespace: Option<&str>, program: &str, args: &[&str]) -> Command {
    let mut command = if let Some(namespace) = namespace {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", namespace, program]);
        command
    } else {
        Command::new(program)
    };
    command.args(args);
    command
}

fn checked(command: &mut Command) -> Result<String, CommandError> {
    let output = command
        .output()
        .map_err(|error| CommandError::Failed(format!("{command:?}: {error}")))?;
    if !output.status.success() {
        return Err(CommandError::Failed(format!(
            "{command:?}: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn ip(args: &[&str]) -> Result<String, CommandError> {
    checked(Command::new("ip").args(args))
}

fn ns_ip(namespace: &str, args: &[&str]) -> Result<String, CommandError> {
    checked(&mut namespace_command(Some(namespace), "ip", args))
}

fn query(
    namespace: Option<&str>,
    server: &str,
    port: &str,
    domain: &str,
) -> Result<String, CommandError> {
    let count = NEXT_QUERY.fetch_add(1, Ordering::Relaxed);
    let host = format!("r{count}.{domain}");
    checked(&mut namespace_command(
        namespace,
        "dig",
        &[
            "-4",
            &format!("@{server}"),
            "-p",
            port,
            &host,
            "A",
            "+short",
            "+time=1",
            "+tries=1",
            "+notcp",
        ],
    ))
}

fn write_file(path: &Path, contents: &str) -> Result<(), CommandError> {
    fs::write(path, contents)
        .map_err(|error| CommandError::Failed(format!("write {}: {error}", path.display())))
}

struct Lab {
    dir: TempDirectory,
    observer: Observer,
    namespaces: Vec<String>,
    upstreams: Vec<Service>,
    resolver: Option<Service>,
}

impl Lab {
    fn new() -> Self {
        assert_eq!(env::consts::OS, "linux");
        let parent = env::var_os("SLATE7_FIXTURE_PARENT_NET")
            .expect("use scripts/slate7-linux-fixtures.sh to create an isolated router");
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
            parent,
            "refusing to change the host network namespace"
        );
        assert!(
            fs::read_to_string("/proc/self/mountinfo")
                .unwrap()
                .lines()
                .any(|entry| entry.split_whitespace().nth(4) == Some("/run")
                    && entry.contains(" - tmpfs slate7-fixture ")),
            "refusing to create named namespaces without the private fixture /run"
        );

        let dir = TempDirectory::new();
        let observer = Observer {
            lan: format!("slate-lan-{}", std::process::id()),
            resolvers: dir.path().join("resolver.conf"),
        };
        let mut lab = Self {
            dir,
            observer,
            namespaces: Vec::new(),
            upstreams: Vec::new(),
            resolver: None,
        };
        lab.configure().expect("configure isolated IPv4 topology");
        lab
    }

    fn configure(&mut self) -> Result<(), CommandError> {
        let lan = self.observer.lan.clone();
        self.add_namespace(&lan)?;
        ip(&["link", "set", "lo", "up"])?;
        Self::veth("slate-lan", LAN_IP, "24", "lan-peer", "10.90.0.2", &lan)?;
        ns_ip(&lan, &["-4", "route", "add", "default", "via", LAN_IP])?;

        for route in [DIRECT, VPN] {
            let namespace = format!("{}-{}", route.interface, std::process::id());
            self.add_namespace(&namespace)?;
            Self::veth(
                route.interface,
                route.router_ip,
                "30",
                "wan-peer",
                route.peer_ip,
                &namespace,
            )?;
            ns_ip(
                &namespace,
                &[
                    "-4",
                    "addr",
                    "add",
                    &format!("{UPSTREAM_IP}/32"),
                    "dev",
                    "lo",
                ],
            )?;
            ns_ip(
                &namespace,
                &["-4", "route", "add", "10.90.0.0/24", "via", route.router_ip],
            )?;
            self.upstreams.push(start_dnsmasq(
                Some(&namespace),
                UPSTREAM_IP,
                "53",
                "probe.test",
                route.answer,
                None,
            )?);
            self.install_route(route)?;
            await_answer(
                || query(None, UPSTREAM_IP, "53", "probe.test"),
                route.answer,
            )?;
        }
        write_file(Path::new("/proc/sys/net/ipv4/ip_forward"), "1")?;
        self.nft(
            "add table ip slate7_fixture\n\
             add chain ip slate7_fixture forwarding { type filter hook forward priority 0; policy drop; }\n\
             add chain ip slate7_fixture dns { type filter hook output priority 0; policy accept; }\n",
        )?;
        self.close(false)?;
        self.replace_resolver(None)
    }

    fn add_namespace(&mut self, name: &str) -> Result<(), CommandError> {
        ip(&["netns", "add", name])?;
        self.namespaces.push(name.to_owned());
        ns_ip(name, &["link", "set", "lo", "up"])?;
        Ok(())
    }

    fn veth(
        router_name: &str,
        router_ip: &str,
        prefix: &str,
        peer_name: &str,
        peer_ip: &str,
        namespace: &str,
    ) -> Result<(), CommandError> {
        ip(&[
            "link",
            "add",
            router_name,
            "type",
            "veth",
            "peer",
            "name",
            peer_name,
        ])?;
        ip(&["link", "set", peer_name, "netns", namespace])?;
        ip(&[
            "-4",
            "addr",
            "add",
            &format!("{router_ip}/{prefix}"),
            "dev",
            router_name,
        ])?;
        ip(&["link", "set", router_name, "up"])?;
        ns_ip(
            namespace,
            &[
                "-4",
                "addr",
                "add",
                &format!("{peer_ip}/{prefix}"),
                "dev",
                peer_name,
            ],
        )?;
        ns_ip(namespace, &["link", "set", peer_name, "up"])?;
        Ok(())
    }

    fn install_route(&self, route: PathRoute) -> Result<(), CommandError> {
        ip(&[
            "-4",
            "route",
            "replace",
            &format!("{UPSTREAM_IP}/32"),
            "via",
            route.peer_ip,
            "dev",
            route.interface,
        ])?;
        Ok(())
    }

    fn verify_route(&self, route: PathRoute) -> Result<(), CommandError> {
        let observed = ip(&["-4", "route", "get", UPSTREAM_IP])?;
        let expected = format!("via {} dev {}", route.peer_ip, route.interface);
        if !observed.contains(&expected) {
            return Err(CommandError::Failed(format!(
                "expected {expected}, got {observed}"
            )));
        }
        Ok(())
    }

    fn replace_resolver(&mut self, upstream: Option<&str>) -> Result<(), CommandError> {
        self.resolver.take();
        let config =
            upstream.map_or_else(String::new, |upstream| format!("nameserver {upstream}\n"));
        let resolvers = &self.observer.resolvers;
        write_file(resolvers, &config)?;
        self.resolver = Some(start_dnsmasq(
            None,
            LAN_IP,
            ROUTER_DNS_PORT,
            "local.test",
            LAN_IP,
            Some(resolvers),
        )?);
        await_answer(
            || self.observer.query(LAN_IP, ROUTER_DNS_PORT, "local.test"),
            LAN_IP,
        )
    }

    fn nft(&self, commands: &str) -> Result<(), CommandError> {
        let path = self.dir.path().join("rules.nft");
        write_file(&path, commands)?;
        checked(Command::new("nft").arg("-f").arg(path))?;
        Ok(())
    }

    fn close(&self, fail_rollback: bool) -> Result<(), CommandError> {
        let extra = if fail_rollback {
            "add rule ip slate7_fixture missing_chain accept\n"
        } else {
            ""
        };
        self.nft(&format!(
            "flush chain ip slate7_fixture forwarding\n\
             flush chain ip slate7_fixture dns\n\
             add rule ip slate7_fixture dns udp dport 53 reject\n{extra}",
        ))
    }

    fn open(&self, route: PathRoute) -> Result<(), CommandError> {
        let device = route.interface;
        self.nft(&format!(
            "flush chain ip slate7_fixture forwarding\n\
             flush chain ip slate7_fixture dns\n\
             add rule ip slate7_fixture forwarding iifname \"slate-lan\" oifname \"{device}\" udp dport 53 accept\n\
             add rule ip slate7_fixture forwarding iifname \"{device}\" oifname \"slate-lan\" udp sport 53 accept\n\
             add rule ip slate7_fixture dns oifname != \"{device}\" udp dport 53 reject\n",
        ))
    }

    fn verify_live(&self, route: PathRoute) -> Result<(), CommandError> {
        let forward = self.observer.query(UPSTREAM_IP, "53", "probe.test")?;
        if forward != route.answer {
            return Err(CommandError::Failed(format!(
                "unexpected forwarded answer {forward:?}"
            )));
        }
        let resolver = self.observer.query(LAN_IP, ROUTER_DNS_PORT, "probe.test")?;
        if resolver != route.answer {
            return Err(CommandError::Failed(format!(
                "unexpected resolver answer {resolver:?}"
            )));
        }
        Ok(())
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.resolver.take();
        self.upstreams.clear();
        let _ = checked(Command::new("nft").args(["delete", "table", "ip", "slate7_fixture"]));
        for namespace in self.namespaces.iter().rev() {
            let _ = ip(&["netns", "del", namespace]);
        }
        for device in ["slate-lan", DIRECT.interface, VPN.interface] {
            let _ = ip(&["link", "del", device]);
        }
    }
}

fn start_dnsmasq(
    namespace: Option<&str>,
    address: &str,
    port: &str,
    zone: &str,
    answer: &str,
    resolvers: Option<&Path>,
) -> Result<Service, CommandError> {
    let mut command = namespace_command(
        namespace,
        "dnsmasq",
        &[
            "--no-daemon",
            "--conf-file=/dev/null",
            "--user=root",
            "--bind-interfaces",
            "--no-hosts",
            "--cache-size=0",
            &format!("--port={port}"),
            &format!("--listen-address={address}"),
            &format!("--address=/{zone}/{answer}"),
        ],
    );
    if let Some(resolvers) = resolvers {
        command.arg(format!("--resolv-file={}", resolvers.display()));
    } else {
        command.arg("--no-resolv");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .map(Service)
        .map_err(|error| CommandError::Failed(format!("{command:?}: {error}")))
}

fn await_answer(
    mut query: impl FnMut() -> Result<String, CommandError>,
    expected: &str,
) -> Result<(), CommandError> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let observed = query();
        if observed.as_deref() == Ok(expected) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(CommandError::Failed(format!(
                "DNS readiness expected {expected}, observed {observed:?}"
            )));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

enum Fault {
    None,
    Resolver,
    Rollback,
    Late {
        entered: SyncSender<()>,
        release: Receiver<()>,
    },
    Helper {
        orphan: bool,
    },
}

struct Adapter<'a> {
    lab: &'a mut Lab,
    fault: Fault,
    opened: bool,
}

impl Adapter<'_> {
    fn helper(&self, context: &CommandContext<'_>, orphan: bool) -> Result<(), CommandError> {
        let directory = self.lab.dir.path();
        let mut helper = Helper::launch(directory, orphan)
            .map_err(|error| CommandError::Failed(error.to_string()))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let markers: &[&str] = if orphan {
            &["parent-exited", "descendant-ready"]
        } else {
            &["stalled-ready"]
        };
        for marker in markers {
            wait_for(&directory.join(marker), deadline)
                .map_err(|error| CommandError::Failed(error.to_string()))?;
        }
        terminate_at_deadline(
            &mut helper,
            Instant::now() + Duration::from_millis(30),
            || context.check(),
        )
    }
}

impl CommandRunner for Adapter<'_> {
    fn run(
        &mut self,
        context: &CommandContext<'_>,
        action: Action,
        target: &Selection,
    ) -> Result<(), CommandError> {
        context.check()?;
        let route = match target {
            Selection::Direct => DIRECT,
            Selection::VpnFixed(_) => VPN,
        };
        match action {
            Action::CloseEgress => self
                .lab
                .close(self.opened && matches!(self.fault, Fault::Rollback)),
            Action::ClearDns => self.lab.replace_resolver(None),
            Action::StopVpns | Action::StartWireGuard => Ok(()),
            Action::PreparePath => {
                self.lab.install_route(route)?;
                if let Fault::Helper { orphan } = self.fault {
                    return self.helper(context, orphan);
                }
                let upstream = if matches!(self.fault, Fault::Resolver | Fault::Rollback) {
                    INVALID_UPSTREAM
                } else {
                    UPSTREAM_IP
                };
                self.lab.replace_resolver(Some(upstream))
            }
            Action::VerifyPath => self.lab.verify_route(route),
            Action::OpenEgress => {
                self.lab.open(route)?;
                self.opened = true;
                Ok(())
            }
            Action::VerifyLivePath => {
                self.lab.verify_live(route)?;
                if let Fault::Late { entered, release } = &self.fault {
                    entered.send(()).unwrap();
                    release.recv_timeout(Duration::from_secs(10)).unwrap();
                }
                Ok(())
            }
        }
    }
}

fn controller(lab: &mut Lab, fault: Fault) -> Controller<Adapter<'_>> {
    Controller::new(Adapter {
        lab,
        fault,
        opened: false,
    })
}

fn failures(error: TransitionError) -> Vec<ActionFailure> {
    let TransitionError::ActionsFailed(failures) = error else {
        panic!("expected command failures, got {error:?}");
    };
    failures
}

#[test]
#[ignore = "requires scripts/slate7-linux-fixtures.sh in a disposable Linux VM"]
fn route_switch_changes_real_lan_forwarding_and_resolver_answers() {
    let mut lab = Lab::new();
    let observer = lab.observer.clone();
    let mut ctl = controller(&mut lab, Fault::None);
    let canceled = AtomicBool::new(false);

    ctl.enter_direct(&canceled).unwrap();
    assert_eq!(ctl.status().state, State::Active);
    assert_eq!(ctl.status().effective, Some(Selection::Direct));
    observer.assert_active(DIRECT);

    ctl.select_vpn_fixed(PROFILE, &canceled).unwrap();
    assert_eq!(ctl.status().state, State::Active);
    assert_eq!(
        ctl.status().effective,
        Some(Selection::VpnFixed(PROFILE.into()))
    );
    observer.assert_active(VPN);
}

#[test]
#[ignore = "requires scripts/slate7-linux-fixtures.sh in a disposable Linux VM"]
fn actual_resolver_failure_rolls_back_to_closed_egress() {
    let mut lab = Lab::new();
    let observer = lab.observer.clone();
    let mut ctl = controller(&mut lab, Fault::Resolver);

    let failures = failures(
        ctl.select_vpn_fixed(PROFILE, &AtomicBool::new(false))
            .unwrap_err(),
    );
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0].action, Action::VerifyLivePath);
    assert!(
        matches!(&failures[0].cause, CommandError::Failed(error) if error.contains("resolver") || error.contains("5353"))
    );
    assert_eq!(ctl.status().state, State::Blocked);
    assert_eq!(ctl.status().effective, None);
    observer.assert_closed();
}

#[test]
#[ignore = "requires scripts/slate7-linux-fixtures.sh in a disposable Linux VM"]
fn rejected_rollback_transaction_leaves_observed_forwarding_unverified() {
    let mut lab = Lab::new();
    let observer = lab.observer.clone();
    let mut ctl = controller(&mut lab, Fault::Rollback);

    let failures = failures(
        ctl.select_vpn_fixed(PROFILE, &AtomicBool::new(false))
            .unwrap_err(),
    );
    assert_eq!(
        failures
            .iter()
            .map(|failure| failure.action)
            .collect::<Vec<_>>(),
        [Action::VerifyLivePath, Action::CloseEgress]
    );
    assert!(
        matches!(&failures[1].cause, CommandError::Failed(error) if error.contains("missing_chain"))
    );
    assert_eq!(ctl.status().state, State::Unverified);
    assert_eq!(ctl.status().effective, None);
    assert_eq!(observer.forwarded().as_deref(), Some(VPN.answer));
    observer.assert_empty_resolver();
}

#[test]
#[ignore = "requires scripts/slate7-linux-fixtures.sh in a disposable Linux VM"]
fn late_success_after_cancellation_closes_applied_routes_and_resolver() {
    let mut lab = Lab::new();
    let observer = lab.observer.clone();
    let canceled = AtomicBool::new(false);
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let mut ctl = controller(
        &mut lab,
        Fault::Late {
            entered: entered_tx,
            release: release_rx,
        },
    );

    thread::scope(|scope| {
        let transition = scope.spawn(|| ctl.select_vpn_fixed(PROFILE, &canceled));
        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        observer.assert_active(VPN);
        canceled.store(true, Ordering::SeqCst);
        release_tx.send(()).unwrap();
        let failures = failures(transition.join().unwrap().unwrap_err());
        assert_eq!(
            failures,
            [ActionFailure {
                action: Action::VerifyLivePath,
                cause: CommandError::Canceled,
            }]
        );
    });
    assert_eq!(ctl.status().state, State::Blocked);
    assert_eq!(ctl.status().effective, None);
    observer.assert_closed();
}

#[test]
#[ignore = "requires scripts/slate7-linux-fixtures.sh in a disposable Linux VM"]
fn timed_out_helpers_leave_forwarding_and_resolver_closed() {
    for orphan in [false, true] {
        let mut lab = Lab::new();
        let observer = lab.observer.clone();
        let directory = lab.dir.path().to_owned();
        let mut ctl = controller(&mut lab, Fault::Helper { orphan });
        let failures = failures(
            ctl.select_vpn_fixed(PROFILE, &AtomicBool::new(false))
                .unwrap_err(),
        );
        assert_eq!(
            failures,
            [ActionFailure {
                action: Action::PreparePath,
                cause: CommandError::TimedOut,
            }]
        );
        assert_eq!(ctl.status().state, State::Blocked);
        observer.assert_closed();
        if orphan {
            write_file(&directory.join("release"), "").unwrap();
            assert!(
                wait_for(
                    &directory.join("late-write"),
                    Instant::now() + Duration::from_millis(200)
                )
                .is_err()
            );
        }
    }
}
