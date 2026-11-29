mod command;
mod slate;

pub(crate) use slate::fixed::{reconcile as reconcile_fixed, select as select_fixed};

use std::net::Ipv4Addr;

type Result<T> = std::result::Result<T, String>;

pub fn status() -> Result<u8> {
    slate::Slate::new().print_status()?;
    Ok(0)
}

pub fn rotate(peer: u32) -> Result<u8> {
    let mut router = slate::Slate::lock()?;
    slate::fixed::ensure_idle()?;
    match rotate_with(&mut router, peer)? {
        Outcome::Verified(exit) => {
            println!(r#"{{"outcome":"verified","peer":{peer},"exit":"{exit}"}}"#);
            Ok(0)
        }
        Outcome::Rejected => {
            println!(r#"{{"outcome":"rejected","peer":{peer}}}"#);
            Ok(3)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Position {
    Previous,
    Candidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Observation {
    live: Position,
    same_uplink: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Verified(Ipv4Addr),
    Rejected,
}

trait Router {
    type Plan;

    fn prepare(&mut self, peer: u32) -> Result<(Self::Plan, Position)>;
    /// Read policy, primary, standby, and uplink state after the write has settled.
    fn inspect(&mut self, plan: &Self::Plan) -> Result<Observation>;
    /// Return only after the local writer has exited and cannot issue further mutations.
    fn write(&mut self, plan: &Self::Plan, target: Position) -> Result<()>;
    fn probe(&mut self, plan: &Self::Plan) -> Result<Option<Ipv4Addr>>;
}

fn rotate_with(router: &mut impl Router, peer: u32) -> Result<Outcome> {
    use Position::{Candidate, Previous};

    let (plan, target) = router.prepare(peer)?;
    let before = router.inspect(&plan)?;
    if before.live != Previous || !before.same_uplink {
        return Err("Router state changed during standby preparation".into());
    }

    let changed = target == Candidate;
    let applied = if changed {
        router.write(&plan, target)
    } else {
        Ok(())
    };
    // A local command can time out after the kernel has accepted its update.
    let after_write = router.inspect(&plan)?;
    if after_write.live != target {
        return Err(applied
            .err()
            .unwrap_or_else(|| "Standby write did not take effect".into()));
    }

    let health = if after_write.same_uplink {
        router.probe(&plan)
    } else {
        Err("Uplink changed during the standby write".into())
    };
    let after_probe = router.inspect(&plan)?;
    if after_probe.live == target
        && after_probe.same_uplink
        && let Ok(Some(exit)) = health
    {
        return Ok(Outcome::Verified(exit));
    }
    if !changed {
        return Err(health
            .err()
            .unwrap_or_else(|| "Current standby could not be verified".into()));
    }

    if after_probe.live == Candidate {
        let restored = router.write(&plan, Previous);
        if router.inspect(&plan)?.live != Previous {
            return Err(restored
                .err()
                .unwrap_or_else(|| "Previous standby was not restored".into()));
        }
    }
    let restored_exit = router.probe(&plan)?;
    let restored = router.inspect(&plan)?;
    if restored.live != Previous || restored_exit.is_none() {
        return Err("Previous standby was restored without verified connectivity".into());
    }
    if !after_write.same_uplink || !after_probe.same_uplink || !restored.same_uplink {
        return Err("Uplink changed during standby rotation; previous standby revalidated".into());
    }
    match health {
        Ok(None) => Ok(Outcome::Rejected),
        Err(error) => Err(error),
        Ok(Some(_)) => {
            Err("Standby changed during verification; previous standby revalidated".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Position::{Candidate, Previous};
    use std::collections::VecDeque;

    const EXIT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Prepare(u32),
        Read(Position),
        Write(Position),
        Probe(Position),
    }

    struct FakeRouter {
        live: Position,
        target: Position,
        probes: VecDeque<Option<Ipv4Addr>>,
        events: Vec<Event>,
        fail_restore: bool,
        fail_preflight: bool,
        timeout: bool,
        pending: bool,
        change_uplink_on_apply: bool,
        same_uplink: bool,
    }

    impl FakeRouter {
        fn new(probes: impl IntoIterator<Item = Option<Ipv4Addr>>) -> Self {
            Self {
                live: Previous,
                target: Candidate,
                probes: probes.into_iter().collect(),
                events: Vec::new(),
                fail_restore: false,
                fail_preflight: false,
                timeout: false,
                pending: false,
                change_uplink_on_apply: false,
                same_uplink: true,
            }
        }
    }

    impl Router for FakeRouter {
        type Plan = ();

        fn prepare(&mut self, peer: u32) -> Result<((), Position)> {
            self.events.push(Event::Prepare(peer));
            if self.fail_preflight {
                return Err("Protection preflight failed".into());
            }
            Ok(((), self.target))
        }

        fn inspect(&mut self, _: &()) -> Result<Observation> {
            // Complete the timed-out update before exposing another snapshot.
            if self.pending {
                self.pending = false;
                self.live = Candidate;
                self.same_uplink = !self.change_uplink_on_apply;
            }
            self.events.push(Event::Read(self.live));
            Ok(Observation {
                live: self.live,
                same_uplink: self.same_uplink,
            })
        }

        fn write(&mut self, _: &(), target: Position) -> Result<()> {
            assert!(!self.pending);
            self.events.push(Event::Write(target));
            if target == Previous && self.fail_restore {
                return Err("Restoration write failed".into());
            }
            if target == Candidate && self.timeout {
                self.pending = true;
                return Err("Standby write timed out".into());
            }
            self.live = target;
            Ok(())
        }

        fn probe(&mut self, _: &()) -> Result<Option<Ipv4Addr>> {
            self.events.push(Event::Probe(self.live));
            Ok(self.probes.pop_front().expect("planned health result"))
        }
    }

    #[test]
    fn healthy_rotation_requires_readback_and_a_bound_exit() {
        let mut router = FakeRouter::new([Some(EXIT)]);
        assert_eq!(rotate_with(&mut router, 2003), Ok(Outcome::Verified(EXIT)));
        assert_eq!(router.live, Candidate);
        assert_eq!(
            router.events,
            [
                Event::Prepare(2003),
                Event::Read(Previous),
                Event::Write(Candidate),
                Event::Read(Candidate),
                Event::Probe(Candidate),
                Event::Read(Candidate),
            ]
        );
    }

    #[test]
    fn blocked_candidate_is_rejected_only_after_restoration_and_verification() {
        let mut router = FakeRouter::new([None, Some(EXIT)]);
        assert_eq!(rotate_with(&mut router, 2003), Ok(Outcome::Rejected));
        assert_eq!(router.live, Previous);
        assert_eq!(
            router.events,
            [
                Event::Prepare(2003),
                Event::Read(Previous),
                Event::Write(Candidate),
                Event::Read(Candidate),
                Event::Probe(Candidate),
                Event::Read(Candidate),
                Event::Write(Previous),
                Event::Read(Previous),
                Event::Probe(Previous),
                Event::Read(Previous),
            ]
        );
    }

    #[test]
    fn failed_restoration_is_an_operational_error() {
        let mut router = FakeRouter::new([None]);
        router.fail_restore = true;
        assert_eq!(
            rotate_with(&mut router, 2003),
            Err("Restoration write failed".into())
        );
        assert_eq!(router.live, Candidate);
        assert!(
            router
                .events
                .ends_with(&[Event::Write(Previous), Event::Read(Candidate)])
        );
    }

    #[test]
    fn restored_standby_without_a_bound_exit_is_an_operational_error() {
        let mut router = FakeRouter::new([None, None]);
        assert!(rotate_with(&mut router, 2003).is_err());
        assert_eq!(router.live, Previous);
    }

    #[test]
    fn late_apply_after_timeout_is_read_back_before_any_recovery_write() {
        let mut router = FakeRouter::new([None, Some(EXIT)]);
        router.timeout = true;
        assert_eq!(rotate_with(&mut router, 2003), Ok(Outcome::Rejected));
        assert_eq!(
            &router.events[2..],
            [
                Event::Write(Candidate),
                Event::Read(Candidate),
                Event::Probe(Candidate),
                Event::Read(Candidate),
                Event::Write(Previous),
                Event::Read(Previous),
                Event::Probe(Previous),
                Event::Read(Previous),
            ]
        );
    }

    #[test]
    fn healthy_late_apply_is_verified_without_issuing_a_second_write() {
        let mut router = FakeRouter::new([Some(EXIT)]);
        router.timeout = true;
        assert_eq!(rotate_with(&mut router, 2003), Ok(Outcome::Verified(EXIT)));
        assert!(router.events.ends_with(&[
            Event::Write(Candidate),
            Event::Read(Candidate),
            Event::Probe(Candidate),
            Event::Read(Candidate),
        ]));
    }

    #[test]
    fn changed_uplink_during_late_apply_restores_before_returning_an_error() {
        let mut router = FakeRouter::new([Some(EXIT)]);
        router.timeout = true;
        router.change_uplink_on_apply = true;
        assert_eq!(
            rotate_with(&mut router, 2003),
            Err("Uplink changed during standby rotation; previous standby revalidated".into())
        );
        assert_eq!(router.live, Previous);
        assert!(!router.events.contains(&Event::Probe(Candidate)));
    }

    #[test]
    fn failed_preflight_and_already_selected_peer_issue_no_writes() {
        let mut router = FakeRouter::new([Some(EXIT)]);
        router.fail_preflight = true;
        assert!(rotate_with(&mut router, 2003).is_err());
        assert_eq!(router.events, [Event::Prepare(2003)]);
        router.fail_preflight = false;
        router.target = Previous;
        assert_eq!(rotate_with(&mut router, 2001), Ok(Outcome::Verified(EXIT)));
        assert!(
            !router
                .events
                .iter()
                .any(|event| matches!(event, Event::Write(_)))
        );
    }
}
