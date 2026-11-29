//! Process-group cleanup shared by the bounded command runners.

use std::ffi::c_void;
use std::io;
use std::process::{Child, ExitStatus};

const P_PID: i32 = 1;
const WNOHANG: i32 = 1;
const WEXITED: i32 = 4;
const SIGKILL: i32 = 9;
const ESRCH: i32 = 3;

#[cfg(target_os = "linux")]
const WNOWAIT: i32 = 0x0100_0000;
#[cfg(target_os = "macos")]
const WNOWAIT: i32 = 0x20;

unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn waitid(kind: i32, id: u32, info: *mut c_void, options: i32) -> i32;
}

/// Observe exit while reserving the leader PID until group cleanup.
pub(crate) fn exited_without_reaping(id: u32) -> io::Result<bool> {
    // Linux and Darwin put si_signo first in siginfo_t, whose storage is
    // at most 128 bytes with 8-byte alignment on the supported hosts.
    let mut info = [0_u64; 16];
    // SAFETY: info is aligned, writable storage for siginfo_t and id is our child.
    let result = unsafe {
        waitid(
            P_PID,
            id,
            info.as_mut_ptr().cast(),
            WEXITED | WNOHANG | WNOWAIT,
        )
    };
    if result == -1 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(io::Error::new(error.kind(), format!("waitid: {error}")));
    }
    // The buffer starts zeroed and waitid sets si_signo when a child has exited.
    let first_word = info[0].to_ne_bytes();
    Ok(first_word[..4] != [0; 4])
}

/// Signal the group while the PID is reserved, then reap its direct child.
pub(crate) fn stop_group_and_reap(child: &mut Child) -> io::Result<ExitStatus> {
    // SAFETY: process_group(0) assigned this child the group matching its PID.
    let group_result = unsafe { kill(-(child.id() as i32), SIGKILL) };
    let group_error = (group_result == -1).then(io::Error::last_os_error);
    #[cfg(target_os = "macos")]
    let group_error = group_error.filter(|error| {
        error.kind() != io::ErrorKind::PermissionDenied || !only_exited_leader(child.id())
    });
    if let Some(error) = group_error
        && error.raw_os_error() != Some(ESRCH)
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(error.kind(), format!("kill group: {error}")));
    }
    child.wait()
}

#[cfg(target_os = "macos")]
fn only_exited_leader(id: u32) -> bool {
    // Darwin can return EPERM for a group containing only its zombie leader.
    // Require a waitable exit and a group listing containing just that PID.
    unsafe extern "C" {
        fn proc_listpids(kind: u32, group: u32, buffer: *mut i32, size: i32) -> i32;
    }
    const PROC_PGRP_ONLY: u32 = 2;
    let mut pids = [0_i32; 2];
    if !matches!(exited_without_reaping(id), Ok(true)) {
        return false;
    }
    // SAFETY: pids is writable for the specified size; kind selects a process group.
    let count = unsafe {
        proc_listpids(
            PROC_PGRP_ONLY,
            id,
            pids.as_mut_ptr(),
            size_of_val(&pids) as i32,
        )
    };
    count as usize == size_of::<i32>() && pids[0] as u32 == id
}
