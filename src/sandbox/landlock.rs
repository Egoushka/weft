//! The in-process backend: a Landlock ruleset the child puts on itself.

use super::policy::{policy_error, SandboxPolicy};
use crate::error::Result;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const LANDLOCK_READ_PATHS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc"];
const LANDLOCK_DEV_PATHS: &[&str] = &["/dev"];

// Linux Landlock ABI constants (uapi/linux/landlock.h).
const LL_SYS_CREATE_RULESET: libc::c_long = 444;
const LL_SYS_ADD_RULE: libc::c_long = 445;
const LL_SYS_RESTRICT_SELF: libc::c_long = 446;
const LL_CREATE_VERSION: u32 = 1;
const LL_RULE_PATH_BENEATH: u32 = 1;
const LL_FS_EXECUTE: u64 = 1 << 0;
const LL_FS_WRITE_FILE: u64 = 1 << 1;
const LL_FS_READ_FILE: u64 = 1 << 2;
const LL_FS_READ_DIR: u64 = 1 << 3;
const LL_FS_REMOVE_DIR: u64 = 1 << 4;
const LL_FS_REMOVE_FILE: u64 = 1 << 5;
const LL_FS_MAKE_CHAR: u64 = 1 << 6;
const LL_FS_MAKE_DIR: u64 = 1 << 7;
const LL_FS_MAKE_REG: u64 = 1 << 8;
const LL_FS_MAKE_SOCK: u64 = 1 << 9;
const LL_FS_MAKE_FIFO: u64 = 1 << 10;
const LL_FS_MAKE_BLOCK: u64 = 1 << 11;
const LL_FS_MAKE_SYM: u64 = 1 << 12;
const LL_FS_REFER: u64 = 1 << 13;
const LL_FS_TRUNCATE: u64 = 1 << 14;
const LL_READ: u64 = LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR;
const LL_NET_BIND_TCP: u64 = 1 << 0;
const LL_NET_CONNECT_TCP: u64 = 1 << 1;

/// One Landlock path-beneath rule prepared before fork. The C string keeps
/// the `pre_exec` hook allocation-light.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandlockRule {
    pub path: PathBuf,
    pub access: u64,
    c_path: CString,
}

/// Filesystem and TCP rules applied in the child immediately before exec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandlockPlan {
    pub handled_fs: u64,
    pub handled_net: u64,
    pub use_net: bool,
    pub rules: Vec<LandlockRule>,
    pub note: Option<String>,
}

#[cfg(target_os = "linux")]
pub(super) fn probe_landlock_abi() -> Option<u32> {
    let abi = unsafe {
        libc::syscall(
            LL_SYS_CREATE_RULESET,
            std::ptr::null::<u8>(),
            0usize,
            LL_CREATE_VERSION,
        )
    };
    if abi >= 1 {
        Some(abi as u32)
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn probe_landlock_abi() -> Option<u32> {
    None
}

/// Whether this kernel exposes Landlock (ABI 1 or newer).
pub fn landlock_available() -> bool {
    probe_landlock_abi().is_some()
}

/// Filesystem and network masks supported by the host Landlock ABI.
fn landlock_masks(abi: u32) -> (u64, u64, bool) {
    let mut handled_fs = LL_READ
        | LL_FS_WRITE_FILE
        | LL_FS_REMOVE_DIR
        | LL_FS_REMOVE_FILE
        | LL_FS_MAKE_CHAR
        | LL_FS_MAKE_DIR
        | LL_FS_MAKE_REG
        | LL_FS_MAKE_SOCK
        | LL_FS_MAKE_FIFO
        | LL_FS_MAKE_BLOCK
        | LL_FS_MAKE_SYM;
    if abi >= 2 {
        handled_fs |= LL_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= LL_FS_TRUNCATE;
    }
    let use_net = abi >= 4;
    let handled_net = if use_net {
        LL_NET_BIND_TCP | LL_NET_CONNECT_TCP
    } else {
        0
    };
    (handled_fs, handled_net, use_net)
}

fn landlock_rule(path: &Path, access: u64) -> Result<LandlockRule> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| policy_error("landlock rule path contains a NUL byte"))?;
    Ok(LandlockRule {
        path: path.to_path_buf(),
        access,
        c_path,
    })
}

#[cfg(target_os = "linux")]
pub(super) fn build_landlock_plan(policy: &SandboxPolicy) -> Result<LandlockPlan> {
    let abi = probe_landlock_abi()
        .ok_or_else(|| policy_error("landlock is not available on this kernel"))?;
    let (handled_fs, handled_net, use_net) = landlock_masks(abi);
    let write_mask = handled_fs;
    let mut rules = Vec::new();
    for runtime in LANDLOCK_READ_PATHS {
        let path = PathBuf::from(runtime);
        if path.exists() {
            rules.push(landlock_rule(&path, LL_READ & handled_fs)?);
        }
    }
    for dev in LANDLOCK_DEV_PATHS {
        let path = PathBuf::from(dev);
        if path.exists() {
            rules.push(landlock_rule(
                &path,
                (LL_READ | LL_FS_WRITE_FILE) & handled_fs,
            )?);
        }
    }
    for mount in &policy.mounts {
        let access = if mount.read_only {
            LL_READ & handled_fs
        } else {
            write_mask | LL_READ
        };
        rules.push(landlock_rule(&mount.source, access)?);
    }
    let note = if !policy.network && !use_net {
        Some("landlock network restrictions need ABI 4 or newer".into())
    } else {
        None
    };
    Ok(LandlockPlan {
        handled_fs,
        handled_net: if policy.network { 0 } else { handled_net },
        use_net,
        rules,
        note,
    })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn build_landlock_plan(_policy: &SandboxPolicy) -> Result<LandlockPlan> {
    Err(policy_error("landlock is only available on Linux"))
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Restrict the current process (called from `pre_exec` in the child) with a
/// Landlock ruleset, then allow exec to inherit the restriction.
#[cfg(target_os = "linux")]
pub fn apply_landlock(plan: &LandlockPlan) -> std::io::Result<()> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: plan.handled_fs,
        handled_access_net: plan.handled_net,
    };
    let attr_size = if plan.use_net {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };
    let ruleset = unsafe {
        libc::syscall(
            LL_SYS_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ruleset_fd = ruleset as i32;
    for rule in &plan.rules {
        let parent = unsafe { libc::open(rule.c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if parent < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            unsafe {
                libc::close(ruleset_fd);
            }
            return Err(error);
        }
        let access = rule.access & plan.handled_fs;
        let beneath = LandlockPathBeneathAttr {
            allowed_access: access,
            parent_fd: parent,
        };
        let added = unsafe {
            libc::syscall(
                LL_SYS_ADD_RULE,
                ruleset_fd,
                LL_RULE_PATH_BENEATH,
                &beneath as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        unsafe {
            libc::close(parent);
        }
        if added < 0 {
            let error = std::io::Error::last_os_error();
            unsafe {
                libc::close(ruleset_fd);
            }
            return Err(error);
        }
    }
    let prctl = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if prctl != 0 {
        let error = std::io::Error::last_os_error();
        unsafe {
            libc::close(ruleset_fd);
        }
        return Err(error);
    }
    let restricted = unsafe { libc::syscall(LL_SYS_RESTRICT_SELF, ruleset_fd, 0u32) };
    let result = if restricted < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    };
    unsafe {
        libc::close(ruleset_fd);
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub fn apply_landlock(_plan: &LandlockPlan) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "landlock is only available on Linux",
    ))
}
