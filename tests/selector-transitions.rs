use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};

use wg_selector::selector::{
    Action, ActionFailure, CommandContext, CommandError, CommandRunner, Controller, Selection,
    State, Status, TransitionError,
};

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
struct FakeRouter<'a> {
    calls: Vec<Invocation>,
    allowed: Egress,
    upstream_dns: Option<Selection>,
    fail_at: Option<Action>,
    cancel_during_live_check: Option<&'a AtomicBool>,
}

struct FakeRunner<'a>(&'a RefCell<FakeRouter<'a>>);

impl CommandRunner for FakeRunner<'_> {
    fn run(
        &mut self,
        context: &CommandContext<'_>,
        action: Action,
        target: &Selection,
    ) -> Result<(), CommandError> {
        context.check()?;
        let mut router = self.0.borrow_mut();
        let invocation = Invocation {
            action,
            target: target.clone(),
            before: router.allowed.clone(),
            upstream_dns: router.upstream_dns.clone(),
        };
        router.calls.push(invocation);
        if router.fail_at == Some(action) {
            return Err(CommandError::Failed("injected failure".into()));
        }
        match action {
            Action::CloseEgress => router.allowed = Egress::default(),
            Action::ClearDns => router.upstream_dns = None,
            Action::PreparePath => router.upstream_dns = Some(target.clone()),
            Action::OpenEgress => {
                router.allowed = Egress {
                    forwarding: Some(target.clone()),
                    dns: Some(target.clone()),
                };
            }
            Action::VerifyLivePath => {
                if let Some(flag) = router.cancel_during_live_check {
                    flag.store(true, Ordering::Relaxed);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn start_in_direct<'a>(router: &'a RefCell<FakeRouter<'a>>) -> Controller<FakeRunner<'a>> {
    let mut controller = Controller::new(FakeRunner(router));
    controller.enter_direct(&AtomicBool::new(false)).unwrap();
    let mut router = router.borrow_mut();
    assert_actions(
        &router.calls,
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
    assert_eq!(router.allowed.forwarding, Some(Selection::Direct));
    assert_eq!(router.allowed.dns, Some(Selection::Direct));
    router.calls.clear();
    controller
}

fn assert_actions(calls: &[Invocation], expected: &[Action]) {
    let actual: Vec<_> = calls.iter().map(|call| call.action).collect();
    assert_eq!(actual, expected);
}

fn assert_blocked(status: &Status, router: &FakeRouter<'_>) {
    assert_eq!(status.requested, Some(Selection::VpnFixed(PROFILE.into())));
    assert_eq!(status.effective, None);
    assert_eq!(status.state, State::Blocked);
    assert_eq!(router.allowed, Egress::default());
    assert_eq!(router.upstream_dns, None);
}

#[test]
fn direct_to_vpn_closes_wan_and_dns_before_starting_tunnel() {
    let router = RefCell::new(FakeRouter::default());
    let mut controller = start_in_direct(&router);
    controller
        .select_vpn_fixed(PROFILE, &AtomicBool::new(false))
        .unwrap();
    let router = router.borrow();
    assert_actions(
        &router.calls,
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
    for call in &router.calls[1..6] {
        assert_eq!(call.before, Egress::default(), "before {:?}", call.action);
    }
    let target = Selection::VpnFixed(PROFILE.into());
    let start = &router.calls[2];
    assert_eq!(start.target, target);
    assert_eq!(start.upstream_dns, None);
    assert_eq!(router.allowed.forwarding.as_ref(), Some(&target));
    assert_eq!(router.allowed.dns.as_ref(), Some(&target));
    assert_eq!(controller.status().requested.as_ref(), Some(&target));
    assert_eq!(controller.status().effective, Some(target));
    assert_eq!(controller.status().state, State::Active);
}

#[test]
fn failed_tunnel_leaves_direct_blocked() {
    for failed_action in [Action::StartWireGuard, Action::VerifyPath] {
        let router = RefCell::new(FakeRouter::default());
        let mut controller = start_in_direct(&router);
        router.borrow_mut().fail_at = Some(failed_action);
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
        let router = router.borrow();
        assert_actions(&router.calls, &expected);
        assert_blocked(controller.status(), &router);
    }
}

#[test]
fn guard_closure_failure_prevents_tunnel_start() {
    let router = RefCell::new(FakeRouter::default());
    let mut controller = start_in_direct(&router);
    router.borrow_mut().fail_at = Some(Action::CloseEgress);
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
        &router.borrow().calls,
        &[Action::CloseEgress, Action::CloseEgress, Action::ClearDns],
    );
    assert_eq!(controller.status().state, State::Unverified);
    assert_eq!(controller.status().effective, None);
}

#[test]
fn canceled_live_verification_closes_egress() {
    let canceled = AtomicBool::new(false);
    let router = RefCell::new(FakeRouter::default());
    let mut controller = start_in_direct(&router);
    router.borrow_mut().cancel_during_live_check = Some(&canceled);
    let error = controller.select_vpn_fixed(PROFILE, &canceled).unwrap_err();
    assert_eq!(
        error,
        TransitionError::ActionsFailed(vec![ActionFailure {
            action: Action::VerifyLivePath,
            cause: CommandError::Canceled,
        }]),
    );
    let router = router.borrow();
    assert_actions(
        &router.calls,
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
    assert_blocked(controller.status(), &router);
}
