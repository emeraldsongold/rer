use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Returns whether a shutdown has been requested (e.g. via SIGINT, SIGTERM, or programmatically).
#[must_use]
pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Requests shutdown of running relays programmatically.
pub fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Resets the shutdown flag (primarily useful in tests).
pub fn reset_shutdown() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
}

/// Registers signal handlers for graceful shutdown on SIGINT and SIGTERM.
///
/// # Errors
/// Returns an error if signal handler registration fails.
pub fn register_signal_handlers() -> std::io::Result<()> {
    extern "C" fn handle_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    #[cfg(unix)]
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handle_signal as *const () as libc::sighandler_t;
        // Leave sa_flags = 0 so blocking I/O can be interrupted for timely shutdown.
        action.sa_flags = 0;
        if libc::sigemptyset(&mut action.sa_mask) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }

    #[cfg(not(unix))]
    unsafe {
        if libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        ) == libc::SIG_ERR
        {
            return Err(std::io::Error::last_os_error());
        }
        if libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        ) == libc::SIG_ERR
        {
            return Err(std::io::Error::last_os_error());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn test_shutdown_flag_lifecycle() {
        let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        reset_shutdown();
        assert!(!is_shutdown_requested());
        request_shutdown();
        assert!(is_shutdown_requested());
        reset_shutdown();
        assert!(!is_shutdown_requested());
    }

    #[test]
    fn test_register_signal_handlers_succeeds() {
        let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        reset_shutdown();
        register_signal_handlers().expect("register_signal_handlers should succeed");
        assert!(!is_shutdown_requested());

        #[cfg(unix)]
        {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            let rc_int = unsafe { libc::sigaction(libc::SIGINT, std::ptr::null(), &mut action) };
            assert_eq!(rc_int, 0);
            assert_ne!(action.sa_sigaction, libc::SIG_DFL);
            assert_ne!(action.sa_sigaction, libc::SIG_IGN);

            let rc_term = unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut action) };
            assert_eq!(rc_term, 0);
            assert_ne!(action.sa_sigaction, libc::SIG_DFL);
            assert_ne!(action.sa_sigaction, libc::SIG_IGN);
        }
    }
}
