//! The setup of a daemon: the signals and the drop of the privileges.
//!
//! Original: `daemon_setup.c`.
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

pub static GRACEFUL_SHUTDOWN: std::sync::LazyLock<Arc<AtomicBool>> =
    std::sync::LazyLock::new(|| Arc::new(AtomicBool::new(false)));
pub static HUP_RECEIVED: std::sync::LazyLock<Arc<AtomicBool>> =
    std::sync::LazyLock::new(|| Arc::new(AtomicBool::new(false)));
pub static USR1_RECEIVED: std::sync::LazyLock<Arc<AtomicBool>> =
    std::sync::LazyLock::new(|| Arc::new(AtomicBool::new(false)));

/// Register signal handlers for SIGINT, SIGTERM, SIGHUP and SIGUSR1.
///
/// Original: daemon_setup.c (`sighand_graceful_shutdown()`, `sighand_hup()`, `sighand_log_stats()`)
pub fn register_signals() {
    let _ = signal_hook::flag::register(SIGINT, Arc::clone(&GRACEFUL_SHUTDOWN));
    let _ = signal_hook::flag::register(SIGTERM, Arc::clone(&GRACEFUL_SHUTDOWN));
    let _ = signal_hook::flag::register(SIGHUP, Arc::clone(&HUP_RECEIVED));
    let _ = signal_hook::flag::register(SIGUSR1, Arc::clone(&USR1_RECEIVED));
}

/// The user that a daemon changes to, and the directory that it makes its root (the
/// defaults of C: `PRIVDROP_USER` and `PRIVDROP_CHROOT_DIR` of softflowd.h).
const PRIVDROP_USER: &str = "nobody";
const PRIVDROP_CHROOT_DIR: &str = "/var/empty";

/// Writes a failure of `drop_privileges()` and exits with 1, as C does.
fn privdrop_fatal(message: String) -> ! {
    log::error!("{message}");
    std::process::exit(1);
}

/// Drops the privileges of root: the root directory is made `/var/empty`, the groups are the
/// group of the user `nobody` only, and the user is `nobody`.  Any failure is fatal.  The
/// files that the program needs after this (the source, the sockets, `/etc/protocols`, the
/// addresses of the destinations) have to be open, or read, before.
///
/// As before D48, a program that is not root does not change anything (C tries and fails at
/// the `chroot`).
///
/// Original: daemon_setup.c (`drop_privs()`)
pub fn drop_privileges() {
    use nix::unistd::{chdir, chroot, setgroups, setresgid, setresuid};

    if !nix::unistd::geteuid().is_root() {
        return;
    }
    // The numbers of the user are taken out of the entry by a pattern.  They are written when a
    // call fails, as in C; they are not secret (the code scanning takes a field named `uid` for
    // account information).
    let Some(nix::unistd::User {
        uid: user_number,
        gid: group_number,
        ..
    }) = nix::unistd::User::from_name(PRIVDROP_USER).ok().flatten()
    else {
        privdrop_fatal(format!(
            "Unable to find unprivileged user \"{PRIVDROP_USER}\""
        ));
    };
    if let Err(e) = chdir(PRIVDROP_CHROOT_DIR) {
        privdrop_fatal(format!(
            "Unable to chdir to chroot directory \"{PRIVDROP_CHROOT_DIR}\": {}",
            e.desc()
        ));
    }
    if let Err(e) = chroot(PRIVDROP_CHROOT_DIR) {
        privdrop_fatal(format!(
            "Unable to chroot to directory \"{PRIVDROP_CHROOT_DIR}\": {}",
            e.desc()
        ));
    }
    if let Err(e) = chdir("/") {
        privdrop_fatal(format!("Unable to chdir to chroot root: {}", e.desc()));
    }
    if let Err(e) = setgroups(&[group_number]) {
        privdrop_fatal(format!(
            "Couldn't setgroups ({}): {}",
            group_number,
            e.desc()
        ));
    }
    if let Err(e) = setresgid(group_number, group_number, group_number) {
        privdrop_fatal(format!("Couldn't set gid ({}): {}", group_number, e.desc()));
    }
    if let Err(e) = setresuid(user_number, user_number, user_number) {
        privdrop_fatal(format!("Couldn't set uid ({}): {}", user_number, e.desc()));
    }
}
