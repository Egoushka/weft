use std::fs;
use tempfile::tempdir;
use weft::capability::CapabilityRequest;
use weft::executor::{execute_job_with_backend, RunReport};
use weft::hash::strip_sha256_prefix;
use weft::sandbox::{landlock_available, Backend, SandboxMode};
use weft::scheduler::JobSpec;
use weft::{Kernel, Result};

fn req(kind: &str, scope: &str) -> CapabilityRequest {
    CapabilityRequest {
        kind: kind.into(),
        scope: Some(scope.into()),
        max: None,
    }
}

fn job(id: &str, command: Vec<String>, requires: Vec<CapabilityRequest>) -> JobSpec {
    JobSpec {
        id: id.into(),
        command,
        cwd: None,
        requires,
        priority: 0,
        max_attempts: 1,
        retry_backoff_ms: 0,
        not_before_ms: None,
        inputs: Vec::new(),
        environment: Default::default(),
        sandbox: SandboxMode::Required,
        timeout_ms: Some(10_000),
        limits: Default::default(),
    }
}

fn stdout(kernel: &Kernel, report: &RunReport) -> String {
    let hash = strip_sha256_prefix(report.stdout.as_deref().unwrap());
    String::from_utf8(kernel.cas().get(hash).unwrap()).unwrap()
}

#[test]
fn landlock_backend_enforces_workspace_reads_and_writes() -> Result<()> {
    if !landlock_available() {
        eprintln!("skipping landlock test: kernel has no Landlock");
        return Ok(());
    }
    let root = tempdir().unwrap();
    let workspace = root.path().join("workspace");
    let outside = root.path().join("outside");
    fs::create_dir_all(workspace.join("src"))?;
    fs::create_dir_all(workspace.join("out"))?;
    fs::create_dir_all(&outside)?;
    fs::write(workspace.join("src/in.txt"), "inside\n")?;
    fs::write(outside.join("secret.txt"), "topsecret\n")?;

    let mut kernel = Kernel::open_with_workspace(root.path().join("state"), &workspace)?;
    let grants = [
        req("process.exec", "$workspace"),
        req("fs.read", "$workspace"),
        req("fs.write", "$workspace/out"),
    ];
    for grant in &grants {
        kernel.grant(&grant.kind, grant.scope.clone(), None)?;
    }
    let script = "cat src/in.txt > out/copied.txt\n\
                  printf 'write:%s\\n' \"$?\"\n\
                  cat \"$1\" >/dev/null 2>&1\n\
                  printf 'read-outside:%s\\n' \"$?\"\n\
                  printf x > \"$2/escape.txt\" 2>/dev/null\n\
                  printf 'write-outside:%s\\n' \"$?\"\n\
                  cat /etc/hostname >/dev/null 2>&1\n\
                  printf 'read-etc:%s\\n' \"$?\"\n";
    let command = vec![
        "sh".into(),
        "-c".into(),
        script.into(),
        "sh".into(),
        outside.join("secret.txt").to_string_lossy().into_owned(),
        outside.to_string_lossy().into_owned(),
    ];
    kernel.enqueue(job("fs", command, grants.to_vec()))?;
    let report = execute_job_with_backend(&mut kernel, "fs", 100, Some(Backend::Landlock))?;
    assert_eq!(report.state, "succeeded", "{:?}", report.error);
    assert_eq!(report.exit_code, Some(0));
    assert_eq!(report.sandbox, "landlock");
    assert!(report.sandbox_enforced);
    let text = stdout(&kernel, &report);
    assert!(text.contains("write:0"), "{text}");
    assert!(text.contains("read-outside:1"), "{text}");
    assert!(!text.contains("write-outside:0"), "{text}");
    assert!(text.contains("read-etc:0"), "{text}");
    assert_eq!(
        fs::read_to_string(workspace.join("out/copied.txt"))?,
        "inside\n"
    );
    assert!(!outside.join("escape.txt").exists());
    Ok(())
}

#[test]
fn landlock_backend_enforces_tcp_network_capability() -> Result<()> {
    if !landlock_available() {
        eprintln!("skipping landlock test: kernel has no Landlock");
        return Ok(());
    }
    let root = tempdir().unwrap();
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let mut kernel = Kernel::open_with_workspace(root.path().join("state"), &workspace)?;
    let python = "import socket\n\
                  s = socket.socket()\n\
                  try:\n\
                  \x20   s.settimeout(0.2)\n\
                  \x20   s.connect(('127.0.0.1', 1))\n\
                  \x20   print('connected')\n\
                  except OSError as error:\n\
                  \x20   print(error.errno)\n";
    let base_grants = [
        req("process.exec", "$workspace"),
        req("fs.read", "$workspace"),
    ];
    for grant in &base_grants {
        kernel.grant(&grant.kind, grant.scope.clone(), None)?;
    }
    // Without a net capability, Landlock denies TCP connect with EACCES.
    kernel.enqueue(job(
        "deny-net",
        vec!["python3".into(), "-c".into(), python.into()],
        base_grants.to_vec(),
    ))?;
    let denied = execute_job_with_backend(&mut kernel, "deny-net", 100, Some(Backend::Landlock))?;
    assert_eq!(denied.state, "succeeded", "{:?}", denied.error);
    let text = stdout(&kernel, &denied);
    assert_eq!(text.trim(), "13", "expected EACCES, got {text:?}");

    // With net.connect granted, the same attempt reaches the socket and gets
    // the normal ECONNREFUSED from the unused port.
    kernel.grant("net.connect", Some("*".into()), None)?;
    let mut with_net = base_grants.to_vec();
    with_net.push(req("net.connect", "*"));
    kernel.enqueue(job(
        "allow-net",
        vec!["python3".into(), "-c".into(), python.into()],
        with_net,
    ))?;
    let allowed = execute_job_with_backend(&mut kernel, "allow-net", 100, Some(Backend::Landlock))?;
    assert_eq!(allowed.state, "succeeded", "{:?}", allowed.error);
    let text = stdout(&kernel, &allowed);
    assert_eq!(text.trim(), "111", "expected ECONNREFUSED, got {text:?}");
    Ok(())
}

#[test]
fn landlock_availability_is_reported_on_every_host() {
    // Linux reports what its kernel exposes; non-Linux builds compile with an unsupported fallback and report false.
    #[cfg(not(target_os = "linux"))]
    assert!(!landlock_available());
    #[cfg(target_os = "linux")]
    let _ = landlock_available();
}
