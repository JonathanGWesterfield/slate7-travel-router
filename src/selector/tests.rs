use super::*;

const PROFILE: &str = "us-ny-718";

#[derive(Debug, Default, PartialEq, Eq, Clone)]
struct Egress {
    forwarding: Option<Selection>,
    dns: Option<Selection>,
}

struct Invocation {
    action: Action,
    target: Selection,
    before: Egress,
    upstream_dns: Option<Selection>,
}

#[derive(Default)]
struct FakeRunner<'a> {
    calls: Vec<Invocation>,
    allowed: Egress,
    upstream_dns: Option<Selection>,
    fail_at: Option<Action>,
    cancel_during_live_check: Option<&'a AtomicBool>,
}

impl CommandRunner for FakeRunner<'_> {
    fn run(
        &mut self,
        context: &CommandContext<'_>,
        action: Action,
        target: &Selection,
    ) -> Result<(), CommandError> {
        context.check()?;
        self.calls.push(Invocation {
            action,
            target: target.clone(),
            before: self.allowed.clone(),
            upstream_dns: self.upstream_dns.clone(),
        });
        if self.fail_at == Some(action) {
            return Err(CommandError::Failed("injected failure".into()));
        }
        match action {
            Action::CloseEgress => self.allowed = Egress::default(),
            Action::ClearDns => self.upstream_dns = None,
            Action::PreparePath => self.upstream_dns = Some(target.clone()),
            Action::OpenEgress => {
                self.allowed = Egress {
                    forwarding: Some(target.clone()),
                    dns: Some(target.clone()),
                };
            }
            Action::VerifyLivePath => {
                if let Some(flag) = self.cancel_during_live_check {
                    flag.store(true, Ordering::Relaxed);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn start_in_direct<'a>() -> Controller<FakeRunner<'a>> {
    let mut controller = Controller::new(FakeRunner::default());
    controller.enter_direct(&AtomicBool::new(false)).unwrap();
    assert_actions(
        &controller,
        &[
            Action::CloseEgress,
            Action::ClearDns,
            Action::StopVpns,
            Action::PreparePath,
            Action::VerifyPath,
            Action::OpenEgress,
            Action::VerifyLivePath,
        ],
    );
    assert_eq!(
        controller.runner.allowed.forwarding,
        Some(Selection::Direct)
    );
    assert_eq!(controller.runner.allowed.dns, Some(Selection::Direct));
    controller.runner.calls.clear();
    controller
}

fn assert_actions(controller: &Controller<FakeRunner<'_>>, expected: &[Action]) {
    let actual: Vec<_> = controller
        .runner
        .calls
        .iter()
        .map(|call| call.action)
        .collect();
    assert_eq!(actual, expected);
}

fn assert_blocked(controller: &Controller<FakeRunner<'_>>) {
    assert_eq!(
        controller.status().requested,
        Some(Selection::VpnFixed(PROFILE.into()))
    );
    assert_eq!(controller.status().effective, None);
    assert_eq!(controller.status().state, State::Blocked);
    assert_eq!(controller.runner.allowed, Egress::default());
    assert_eq!(controller.runner.upstream_dns, None);
}

#[test]
fn direct_to_vpn_closes_wan_and_dns_before_starting_tunnel() {
    let mut controller = start_in_direct();
    controller
        .select_vpn_fixed(PROFILE, &AtomicBool::new(false))
        .unwrap();
    assert_actions(
        &controller,
        &[
            Action::CloseEgress,
            Action::ClearDns,
            Action::StartWireGuard,
            Action::PreparePath,
            Action::VerifyPath,
            Action::OpenEgress,
            Action::VerifyLivePath,
        ],
    );
    for call in &controller.runner.calls[1..6] {
        assert_eq!(call.before, Egress::default(), "before {:?}", call.action);
    }
    let target = Selection::VpnFixed(PROFILE.into());
    let start = &controller.runner.calls[2];
    assert_eq!(start.target, target);
    assert_eq!(start.upstream_dns, None);
    assert_eq!(controller.runner.allowed.forwarding.as_ref(), Some(&target));
    assert_eq!(controller.runner.allowed.dns.as_ref(), Some(&target));
    assert_eq!(controller.status().requested.as_ref(), Some(&target));
    assert_eq!(controller.status().effective, Some(target));
    assert_eq!(controller.status().state, State::Active);
}

#[test]
fn failed_tunnel_leaves_direct_blocked() {
    for failed_action in [Action::StartWireGuard, Action::VerifyPath] {
        let mut controller = start_in_direct();
        controller.runner.fail_at = Some(failed_action);
        let error = controller
            .select_vpn_fixed(PROFILE, &AtomicBool::new(false))
            .unwrap_err();
        assert_eq!(
            error,
            TransitionError::ActionsFailed(vec![ActionFailure {
                action: failed_action,
                cause: CommandError::Failed("injected failure".into()),
            }]),
        );
        let mut expected = vec![
            Action::CloseEgress,
            Action::ClearDns,
            Action::StartWireGuard,
        ];
        if failed_action == Action::VerifyPath {
            expected.extend([Action::PreparePath, Action::VerifyPath]);
        }
        expected.extend([Action::CloseEgress, Action::ClearDns]);
        assert_actions(&controller, &expected);
        assert_blocked(&controller);
    }
}

#[test]
fn guard_closure_failure_prevents_tunnel_start() {
    let mut controller = start_in_direct();
    controller.runner.fail_at = Some(Action::CloseEgress);
    let error = controller
        .select_vpn_fixed(PROFILE, &AtomicBool::new(false))
        .unwrap_err();
    assert_eq!(
        error,
        TransitionError::ActionsFailed(vec![
            ActionFailure {
                action: Action::CloseEgress,
                cause: CommandError::Failed("injected failure".into()),
            },
            ActionFailure {
                action: Action::CloseEgress,
                cause: CommandError::Failed("injected failure".into()),
            },
        ]),
    );
    assert_actions(
        &controller,
        &[Action::CloseEgress, Action::CloseEgress, Action::ClearDns],
    );
    assert_eq!(controller.status().state, State::Unverified);
    assert_eq!(controller.status().effective, None);
}

#[test]
fn canceled_live_verification_closes_egress() {
    let canceled = AtomicBool::new(false);
    let mut controller = start_in_direct();
    controller.runner.cancel_during_live_check = Some(&canceled);
    let error = controller.select_vpn_fixed(PROFILE, &canceled).unwrap_err();
    assert_eq!(
        error,
        TransitionError::ActionsFailed(vec![ActionFailure {
            action: Action::VerifyLivePath,
            cause: CommandError::Canceled,
        }]),
    );
    assert_actions(
        &controller,
        &[
            Action::CloseEgress,
            Action::ClearDns,
            Action::StartWireGuard,
            Action::PreparePath,
            Action::VerifyPath,
            Action::OpenEgress,
            Action::VerifyLivePath,
            Action::CloseEgress,
            Action::ClearDns,
        ],
    );
    assert_blocked(&controller);
}
