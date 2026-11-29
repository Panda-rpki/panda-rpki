//! Unix process groups, timeouts and signal handling.
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub(super) fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}

pub(super) struct Signals(Vec<(libc::c_int, libc::sighandler_t)>);
impl Signals {
    #[allow(unsafe_code)]
    pub(super) fn install() -> Result<Self, String> {
        STOP.store(false, Ordering::Relaxed);
        let mut guard = Self(Vec::new());
        for signal in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: handler only writes a lock-free atomic; ABI matches signal(2).
            let previous = unsafe { libc::signal(signal, stop as libc::sighandler_t) };
            if previous == libc::SIG_ERR {
                return Err(std::io::Error::last_os_error().to_string());
            }
            guard.0.push((signal, previous));
        }
        Ok(guard)
    }
}
impl Drop for Signals {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        for (signal, handler) in &self.0 {
            // SAFETY: restore the exact handler returned by signal(2).
            unsafe { libc::signal(*signal, *handler) };
        }
    }
}

struct ChildGuard {
    child: Child,
    reaped: bool,
}
impl ChildGuard {
    #[allow(unsafe_code)]
    fn signal_group(&self, signal: libc::c_int) {
        // SAFETY: child is launched in its own group, with pgid equal to child PID.
        unsafe { libc::kill(-(self.child.id() as libc::pid_t), signal) };
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        // Reap every child and terminate residual descendants on all error paths.
        if !self.reaped {
            self.signal_group(libc::SIGKILL);
            let _ = self.child.wait();
        }
    }
}

pub(super) fn execute(
    command: &mut Command,
    timeout: u64,
    grace: u64,
) -> Result<(ExitStatus, Option<&'static str>), String> {
    use std::os::unix::process::CommandExt;
    command.process_group(0);
    let mut child = ChildGuard {
        child: command
            .spawn()
            .map_err(|e| format!("spawn validator: {e}"))?,
        reaped: false,
    };
    let start = Instant::now();
    crate::logging::emit(
        crate::logging::Level::Info,
        "daemon_child_started",
        || serde_json::json!({"pid": child.child.id()}),
    );
    let mut stop_at = None;
    let mut terminated_at = None;
    let mut reason = None;
    let mut killed = false;
    loop {
        if let Some(status) = child
            .child
            .try_wait()
            .map_err(|e| format!("wait validator: {e}"))?
        {
            child.reaped = true;
            return Ok((status, reason));
        }
        if stopping() {
            if stop_at.is_none() {
                crate::logging::emit(
                    crate::logging::Level::Info,
                    "daemon_stop_requested",
                    || serde_json::json!({"grace_secs": grace}),
                );
            }
            stop_at.get_or_insert_with(Instant::now);
        }
        let timed_out = timeout > 0 && start.elapsed().as_secs() >= timeout;
        let grace_expired = stop_at.is_some_and(|at: Instant| at.elapsed().as_secs() >= grace);
        if terminated_at.is_none() && (timed_out || grace_expired) {
            reason = Some(if timed_out { "timeout" } else { "interrupted" });
            crate::logging::emit(
                crate::logging::Level::Warn,
                "daemon_child_terminate",
                || serde_json::json!({"reason": reason, "signal": "SIGTERM", "elapsed_ms": start.elapsed().as_millis()}),
            );
            child.signal_group(libc::SIGTERM);
            terminated_at = Some(Instant::now());
        }
        if !killed && terminated_at.is_some_and(|at| at.elapsed() >= Duration::from_secs(2)) {
            crate::logging::emit(
                crate::logging::Level::Warn,
                "daemon_child_kill",
                || serde_json::json!({"reason": reason, "signal": "SIGKILL"}),
            );
            child.signal_group(libc::SIGKILL);
            killed = true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) fn sleep(seconds: u64) {
    let start = Instant::now();
    while !stopping() && start.elapsed().as_secs() < seconds {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Fork before starting validator worker threads; supervise the whole process group.
#[allow(unsafe_code)]
pub(crate) fn supervise(
    timeout: u64,
    run: impl FnOnce() -> Result<i32, String>,
) -> Result<i32, String> {
    let _signals = Signals::install()?;
    // SAFETY: called only by the single-threaded CLI before validation workers start.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if pid == 0 {
        unsafe {
            libc::setpgid(0, 0);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
            libc::signal(libc::SIGINT, libc::SIG_DFL);
        }
        let code = match run() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("panda-rpki: {e}");
                2
            }
        };
        // `_exit` intentionally skips inherited process destructors after fork.
        // Coverage builds must explicitly save the validator child's counters.
        #[cfg(coverage)]
        unsafe {
            unsafe extern "C" {
                fn __llvm_profile_write_file() -> libc::c_int;
            }
            let _ = __llvm_profile_write_file();
        }
        unsafe { libc::_exit(code) };
    }
    unsafe {
        libc::setpgid(pid, pid);
    }
    let start = Instant::now();
    let mut terminated = None;
    let mut status = 0;
    loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            if terminated.is_some() {
                return Err("validation timed out or was interrupted".into());
            }
            return Ok(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                2
            });
        }
        if waited < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e.to_string());
            }
        }
        if terminated.is_none()
            && (stopping() || (timeout > 0 && start.elapsed().as_secs() >= timeout))
        {
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
            terminated = Some(Instant::now());
        }
        if terminated.is_some_and(|t| t.elapsed() >= Duration::from_secs(2)) {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}
