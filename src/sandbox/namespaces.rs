//! Argv for the two namespace backends, bubblewrap and util-linux `unshare`.

use super::policy::{SandboxPolicy, RUNTIME_PATHS};
use std::path::Path;

/// Full argv for bubblewrap with an empty root populated only by runtime
/// mounts and granted workspace paths. Destination paths mirror host paths so
/// job argv and cwd remain unchanged inside the sandbox.
pub fn build_bwrap_args(policy: &SandboxPolicy) -> Vec<String> {
    let mut argv = vec![
        "bwrap".to_string(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--unshare-all".into(),
        "--cap-drop".into(),
        "ALL".into(),
    ];
    if policy.network {
        argv.push("--share-net".into());
    }
    argv.extend([
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ]);
    for runtime in RUNTIME_PATHS {
        if Path::new(runtime).exists() {
            argv.push("--ro-bind".into());
            argv.push((*runtime).into());
            argv.push((*runtime).into());
        }
    }
    for mount in &policy.mounts {
        argv.push(if mount.read_only {
            "--ro-bind".into()
        } else {
            "--bind".into()
        });
        argv.push(mount.source.to_string_lossy().into_owned());
        argv.push(mount.dest.to_string_lossy().into_owned());
    }
    argv.push("--chdir".into());
    argv.push(policy.cwd.to_string_lossy().into_owned());
    argv.push("--".into());
    argv.extend(policy.command.iter().cloned());
    argv
}

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Full argv for the util-linux `unshare` fallback. The child runs a short
/// POSIX shell prologue that builds a temporary chroot from read-only runtime
/// binds, granted workspace binds, `/proc`, `/dev`, and a tmpfs `/tmp`, then
/// executes the job argv inside it.
pub fn build_unshare_args(policy: &SandboxPolicy) -> Vec<String> {
    let mut script = String::from(
        "set -eu\n\
         root=$(mktemp -d \"${TMPDIR:-/tmp}/weft-sbx.XXXXXX\")\n\
         mounted=\"\"\n\
         cleanup() {\n\
           printf '%s' \"$mounted\" | while IFS= read -r d; do\n\
             [ -z \"$d\" ] || umount -l \"$root$d\" 2>/dev/null || true\n\
           done\n\
           rm -rf \"$root\"\n\
         }\n\
         trap cleanup EXIT\n\
         bind_mount() {\n\
           mode=\"$1\"; src=\"$2\"; dest=\"$3\"\n\
           mkdir -p \"$root$dest\"\n\
           mount --bind \"$src\" \"$root$dest\"\n\
           if [ \"$mode\" = ro ]; then\n\
             mount -o remount,bind,ro \"$root$dest\" 2>/dev/null || true\n\
           fi\n\
           mounted=\"$dest\n$mounted\"\n\
         }\n",
    );
    for runtime in RUNTIME_PATHS {
        if Path::new(runtime).exists() {
            script.push_str(&format!(
                "bind_mount ro {} {}\n",
                shell_quote(runtime),
                shell_quote(runtime)
            ));
        }
    }
    script.push_str(
        "mkdir -p \"$root/proc\" \"$root/dev\" \"$root/tmp\"\n\
         mount -t proc proc \"$root/proc\" 2>/dev/null || true\n\
         mounted=\"/proc\n$mounted\"\n\
         bind_mount rw /dev /dev 2>/dev/null || true\n\
         mount -t tmpfs tmpfs \"$root/tmp\" 2>/dev/null || true\n\
         mounted=\"/tmp\n$mounted\"\n",
    );
    for mount in &policy.mounts {
        let mode = if mount.read_only { "ro" } else { "rw" };
        script.push_str(&format!(
            "bind_mount {} {} {}\n",
            mode,
            shell_quote(&mount.source.to_string_lossy()),
            shell_quote(&mount.dest.to_string_lossy())
        ));
    }
    script.push_str(
        "cwd=\"$1\"\n\
         shift\n\
         chroot \"$root\" /bin/sh -c 'cd \"$1\" || exit 125; shift; exec \"$@\"' weft-cmd \"$cwd\" \"$@\"\n",
    );
    let mut argv = vec![
        "unshare".to_string(),
        "--user".into(),
        "--map-root-user".into(),
        "--mount".into(),
        "--pid".into(),
        "--fork".into(),
        "--kill-child".into(),
        "--propagation".into(),
        "private".into(),
    ];
    if !policy.network {
        argv.push("--net".into());
    }
    argv.extend([
        "/bin/sh".into(),
        "-c".into(),
        script,
        "weft-sbx".into(),
        policy.cwd.to_string_lossy().into_owned(),
    ]);
    argv.extend(policy.command.iter().cloned());
    argv
}
