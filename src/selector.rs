use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    Direct,
    VpnFixed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Unverified,
    Blocked,
    Active,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Status {
    pub requested: Option<Selection>,
    pub effective: Option<Selection>,
    pub state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Atomically close client forwarding and upstream DNS, including the Direct allowlist.
    CloseEgress,
    /// Empty the managed upstream resolver list and reload dnsmasq.
    ClearDns,
    StopVpns,
    StartWireGuard,
    PreparePath,
    /// Check the route and guard. A VPN must also pass a tunnel-bound probe.
    VerifyPath,
    /// Atomically open forwarding and DNS for the verified path.
    OpenEgress,
    VerifyLivePath,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CommandError {
    Canceled,
    TimedOut,
    Failed(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ActionFailure {
    pub action: Action,
    pub cause: CommandError,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransitionError {
    MissingProfileId,
    Canceled,
    ActionsFailed(Vec<ActionFailure>),
}

pub struct CommandContext<'a> {
    deadline: Instant,
    canceled: Option<&'a AtomicBool>,
}

impl CommandContext<'_> {
    pub fn check(&self) -> Result<(), CommandError> {
        if self
            .canceled
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            return Err(CommandError::Canceled);
        }
        if Instant::now() >= self.deadline {
            return Err(CommandError::TimedOut);
        }
        Ok(())
    }
}

pub trait CommandRunner {
    /// Check cancellation and the deadline during execution. When returning, leave no
    /// pending commands that can mutate the router. CloseEgress and ClearDns are idempotent.
    fn run(
        &mut self,
        context: &CommandContext<'_>,
        action: Action,
        target: &Selection,
    ) -> Result<(), CommandError>;
}

pub struct Controller<R> {
    runner: R,
    status: Status,
}

impl<R: CommandRunner> Controller<R> {
    pub fn new(runner: R) -> Self {
        Self {
            runner,
            status: Status {
                requested: None,
                effective: None,
                state: State::Unverified,
            },
        }
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    /// The caller must authorize Direct as an explicit local operator request.
    pub fn enter_direct(&mut self, canceled: &AtomicBool) -> Result<(), TransitionError> {
        self.transition(Selection::Direct, Action::StopVpns, canceled)
    }

    pub fn select_vpn_fixed(
        &mut self,
        profile_id: &str,
        canceled: &AtomicBool,
    ) -> Result<(), TransitionError> {
        if profile_id.trim().is_empty() {
            return Err(TransitionError::MissingProfileId);
        }
        self.transition(
            Selection::VpnFixed(profile_id.to_owned()),
            Action::StartWireGuard,
            canceled,
        )
    }

    fn transition(
        &mut self,
        target: Selection,
        activate: Action,
        canceled: &AtomicBool,
    ) -> Result<(), TransitionError> {
        if canceled.load(Ordering::Relaxed) {
            return Err(TransitionError::Canceled);
        }
        self.status = Status {
            requested: Some(target.clone()),
            effective: None,
            state: State::Unverified,
        };

        let steps = [
            Action::CloseEgress,
            Action::ClearDns,
            activate,
            Action::PreparePath,
            Action::VerifyPath,
            Action::OpenEgress,
            Action::VerifyLivePath,
        ];
        for action in steps {
            if let Err(cause) = self.run(action, &target, Some(canceled)) {
                return Err(self.fail_closed(cause, &target));
            }
        }

        self.status.effective = Some(target);
        self.status.state = State::Active;
        Ok(())
    }

    fn fail_closed(&mut self, cause: ActionFailure, target: &Selection) -> TransitionError {
        // Cleanup has fresh deadlines even when the transition was canceled.
        let mut failures = vec![cause];
        match self.run(Action::CloseEgress, target, None) {
            Ok(()) => self.status.state = State::Blocked,
            Err(failure) => failures.push(failure),
        }
        if let Err(failure) = self.run(Action::ClearDns, target, None) {
            failures.push(failure);
        }
        TransitionError::ActionsFailed(failures)
    }

    fn run(
        &mut self,
        action: Action,
        target: &Selection,
        canceled: Option<&AtomicBool>,
    ) -> Result<(), ActionFailure> {
        let context = CommandContext {
            deadline: Instant::now() + COMMAND_TIMEOUT,
            canceled,
        };
        let result = context
            .check()
            .and_then(|()| self.runner.run(&context, action, target))
            .and_then(|()| context.check());
        result.map_err(|cause| ActionFailure { action, cause })
    }
}

#[cfg(test)]
mod tests;
