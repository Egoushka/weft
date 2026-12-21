use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Cursor};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;
use tempfile::tempdir;
use weft::capability::CapabilityRequest;
use weft::cas::Cas;
use weft::client::Client;
use weft::console;
use weft::executor::{execute_job_with_backend, execute_next_with_backend};
use weft::hash::strip_sha256_prefix;
use weft::protocol::{self, Request};
use weft::sandbox::{
    build_bwrap_args, build_policy, build_unshare_args, plan_command, Backend, SandboxMode,
};
use weft::scheduler::{JobOutcome, JobSpec, JobState};
use weft::sign::{sign_manifest, verify_event_signature, verify_manifest, Identity};
use weft::{Error, Kernel};

fn spec(id: &str, requires: Vec<CapabilityRequest>, sandbox: SandboxMode) -> JobSpec {
    JobSpec {
        id: id.to_string(),
        command: vec!["sh".into(), "-c".into(), "printf hello".into()],
        cwd: None,
        requires,
        priority: 0,
        max_attempts: 1,
        retry_backoff_ms: 0,
        not_before_ms: None,
        inputs: Vec::new(),
        environment: Default::default(),
        sandbox,
        timeout_ms: None,
        limits: Default::default(),
    }
}

fn remaining(kernel: &Kernel, id: &str) -> Option<f64> {
    kernel
        .grants()
        .into_iter()
        .find(|grant| grant.id == id)
        .and_then(|grant| grant.remaining)
}

#[test]
fn budget_leases_reserve_refund_and_consume() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    let budget = kernel
        .grant("spend.usd", Some("ci".into()), Some(5.0))
        .unwrap();
    let request = CapabilityRequest {
        kind: "spend.usd".into(),
        scope: Some("ci".into()),
        max: Some(4.0),
    };
    let mut first = spec("first", vec![request.clone()], SandboxMode::Auto);
    first.max_attempts = 2;
    first.retry_backoff_ms = 10;
    kernel.enqueue(first).unwrap();
    kernel
        .enqueue(spec("second", vec![request.clone()], SandboxMode::Auto))
        .unwrap();
    kernel
        .enqueue(spec("third", vec![request], SandboxMode::Auto))
        .unwrap();

    let started = kernel.start_next(1_000).unwrap().unwrap();
    assert_eq!(started.id, "first");
    assert_eq!(remaining(&kernel, &budget.id), Some(1.0));
    let leases = kernel.leases();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].job_id, "first");
    assert_eq!(leases[0].grant_id, budget.id);
    assert_eq!(leases[0].amount, 4.0);
    assert_eq!(
        kernel.blocked_reason("second").unwrap().as_deref(),
        Some("insufficient available budget for requested leases")
    );
    assert!(kernel.start_next(1_000).unwrap().is_none());

    let head = kernel.head().to_string();
    drop(kernel);
    let mut kernel = Kernel::open(dir.path()).unwrap();
    assert_eq!(kernel.head(), head);
    assert_eq!(remaining(&kernel, &budget.id), Some(1.0));
    assert_eq!(kernel.leases().len(), 1);

    let cancelled = kernel.cancel("first", Some("stop".into()), 1_000).unwrap();
    assert_eq!(cancelled.state, JobState::Cancelled);
    assert_eq!(remaining(&kernel, &budget.id), Some(5.0));
    assert!(kernel.leases().is_empty());

    let second = kernel.start_next(1_000).unwrap().unwrap();
    assert_eq!(second.id, "second");
    assert_eq!(remaining(&kernel, &budget.id), Some(1.0));
    kernel
        .finish(
            "second",
            JobOutcome {
                success: true,
                exit_code: Some(0),
                output: None,
                error: None,
            },
            1_000,
        )
        .unwrap();
    assert_eq!(remaining(&kernel, &budget.id), Some(1.0));
    assert!(kernel.leases().is_empty());
    assert!(kernel.start_next(1_000).unwrap().is_none());
}

#[test]
fn budget_leases_refund_on_retry_and_failure() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    let budget = kernel
        .grant("spend.usd", Some("ci".into()), Some(5.0))
        .unwrap();
    let request = CapabilityRequest {
        kind: "spend.usd".into(),
        scope: Some("ci".into()),
        max: Some(4.0),
    };
    let mut job = spec("retrying", vec![request], SandboxMode::Auto);
    job.max_attempts = 2;
    job.retry_backoff_ms = 5;
    kernel.enqueue(job).unwrap();

    assert_eq!(kernel.start_next(1_000).unwrap().unwrap().attempt, 1);
    assert_eq!(remaining(&kernel, &budget.id), Some(1.0));
    let retried = kernel
        .finish(
            "retrying",
            JobOutcome {
                success: false,
                exit_code: Some(1),
                output: None,
                error: Some("boom".into()),
            },
            1_000,
        )
        .unwrap();
    assert_eq!(retried.state, JobState::Queued);
    assert_eq!(retried.not_before_ms, Some(1_005));
    assert_eq!(remaining(&kernel, &budget.id), Some(5.0));
    assert!(kernel.leases().is_empty());
    assert!(kernel.start_next(1_004).unwrap().is_none());

    assert_eq!(kernel.start_next(1_005).unwrap().unwrap().attempt, 2);
    assert_eq!(remaining(&kernel, &budget.id), Some(1.0));
    let failed = kernel
        .finish(
            "retrying",
            JobOutcome {
                success: false,
                exit_code: Some(2),
                output: None,
                error: None,
            },
            1_005,
        )
        .unwrap();
    assert_eq!(failed.state, JobState::Failed);
    assert_eq!(remaining(&kernel, &budget.id), Some(5.0));
    assert!(kernel.leases().is_empty());
}

#[test]
fn signed_events_identity_and_tamper_detection() {
    let dir = tempdir().unwrap();
    let info = {
        let mut kernel = Kernel::open(dir.path()).unwrap();
        kernel.grant("fs.read", None, None).unwrap();
        let info = kernel.identity_info();
        assert_eq!(info.algorithm, "ed25519");
        assert!(info.key_id.starts_with("sha256:"));
        for event in kernel.events() {
            assert_eq!(event.key.as_deref(), Some(info.public_key.as_str()));
            let sig = event.sig.as_deref().unwrap();
            assert!(verify_event_signature(&info.public_key, &event.hash, sig));
        }
        assert_eq!(kernel.verify().unwrap(), kernel.events().len());
        info
    };
    let key_path = dir.path().join("identity.key");
    assert!(key_path.exists());
    let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let reopened = Kernel::open(dir.path()).unwrap();
    assert_eq!(reopened.identity_info(), info);
    drop(reopened);

    let events_path = dir.path().join("events.jsonl");
    let original = fs::read_to_string(&events_path).unwrap();
    let mut lines: Vec<Value> = original
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    lines[0].as_object_mut().unwrap().remove("sig");
    let tampered: String = lines
        .iter()
        .map(|line| serde_json::to_string(line).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&events_path, tampered).unwrap();
    assert!(matches!(
        Kernel::open(dir.path()),
        Err(Error::CorruptLog { .. })
    ));
    fs::write(&events_path, &original).unwrap();
    assert!(Kernel::open(dir.path()).is_ok());

    fs::remove_file(&key_path).unwrap();
    assert!(matches!(
        Kernel::open(dir.path()),
        Err(Error::CorruptLog { .. })
    ));
}

#[test]
fn signed_manifest_envelopes_roundtrip_and_reject_tampering() {
    let identity = Identity::generate().unwrap();
    let body = json!({
        "name": "demo",
        "tools": [{ "name": "scan", "capabilities": ["fs.read"] }]
    });
    let envelope = sign_manifest(&body, &identity).unwrap();
    let verified = verify_manifest(&envelope, Some(identity.public_key_b64url())).unwrap();
    assert_eq!(verified.key_id, identity.key_id());
    assert_eq!(verified.digest, envelope["digest"].as_str().unwrap());
    assert!(verify_manifest(&envelope, None).is_ok());

    let other = Identity::generate().unwrap();
    assert!(verify_manifest(&envelope, Some(other.public_key_b64url())).is_err());
    assert!(verify_manifest(&envelope, Some("sha256:wrong")).is_err());

    let mut tampered_body = envelope.clone();
    tampered_body["body"]["name"] = json!("changed");
    assert!(verify_manifest(&tampered_body, None).is_err());

    let mut bad_signature = envelope.clone();
    bad_signature["sig"] = json!("AAAA");
    assert!(verify_manifest(&bad_signature, None).is_err());
}

#[test]
fn sandbox_policy_builds_bwrap_and_unshare_plans() {
    let dir = tempdir().unwrap();
    let workspace = dir.path();
    fs::create_dir_all(workspace.join("sub")).unwrap();
    fs::create_dir_all(workspace.join("out")).unwrap();
    fs::write(workspace.join("sub/data.txt"), b"x").unwrap();

    let mut job = spec(
        "policy",
        vec![
            CapabilityRequest {
                kind: "process.exec".into(),
                scope: Some("$workspace".into()),
                max: None,
            },
            CapabilityRequest {
                kind: "fs.read".into(),
                scope: Some("$workspace/sub".into()),
                max: None,
            },
            CapabilityRequest {
                kind: "fs.write".into(),
                scope: Some("$workspace/out".into()),
                max: None,
            },
            CapabilityRequest {
                kind: "net.connect".into(),
                scope: Some("*".into()),
                max: None,
            },
        ],
        SandboxMode::Required,
    );
    job.cwd = Some("sub".into());
    let policy = build_policy(workspace, &job).unwrap();
    assert_eq!(policy.cwd, fs::canonicalize(workspace.join("sub")).unwrap());
    assert_eq!(policy.mounts.len(), 2);
    assert!(policy.network);
    let read_mount = policy
        .mounts
        .iter()
        .find(|mount| mount.dest.ends_with("sub"))
        .unwrap();
    assert!(read_mount.read_only);
    let write_mount = policy
        .mounts
        .iter()
        .find(|mount| mount.dest.ends_with("out"))
        .unwrap();
    assert!(!write_mount.read_only);

    let bwrap = build_bwrap_args(&policy);
    assert_eq!(bwrap[0], "bwrap");
    for flag in [
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--share-net",
        "--proc",
        "--dev",
        "--tmpfs",
        "--chdir",
    ] {
        assert!(bwrap.iter().any(|arg| arg == flag), "missing {flag}");
    }
    // The executor clears the environment and applies declared bindings to
    // the child, so no environment or secret value appears in bwrap argv.
    assert!(!bwrap.iter().any(|arg| arg == "--clearenv"));
    assert!(!bwrap.iter().any(|arg| arg == "--setenv"));
    let read_source = read_mount.source.to_string_lossy().into_owned();
    let read_dest = read_mount.dest.to_string_lossy().into_owned();
    assert!(bwrap
        .windows(3)
        .any(|w| w[0] == "--ro-bind" && w[1] == read_source && w[2] == read_dest));
    let write_source = write_mount.source.to_string_lossy().into_owned();
    let write_dest = write_mount.dest.to_string_lossy().into_owned();
    assert!(bwrap
        .windows(3)
        .any(|w| w[0] == "--bind" && w[1] == write_source && w[2] == write_dest));

    let unshare = build_unshare_args(&policy);
    assert_eq!(unshare[0], "unshare");
    assert!(!unshare.iter().any(|arg| arg == "--net"));
    let mut no_net = policy.clone();
    no_net.network = false;
    assert!(build_unshare_args(&no_net).iter().any(|arg| arg == "--net"));

    let mut auto_policy = policy.clone();
    auto_policy.mode = SandboxMode::Auto;
    let auto_fallback = plan_command(&auto_policy, None).unwrap();
    assert!(!auto_fallback.enforced);
    assert_eq!(auto_fallback.backend, None);
    assert_eq!(auto_fallback.argv, policy.command);
    let enforced = plan_command(&policy, Some(Backend::Bubblewrap)).unwrap();
    assert!(enforced.enforced);
    assert_eq!(enforced.backend, Some(Backend::Bubblewrap));
    assert_eq!(enforced.argv[0], "bwrap");
    assert!(matches!(
        plan_command(&policy, None),
        Err(Error::Sandbox(_))
    ));
    let mut none = policy.clone();
    none.mode = SandboxMode::None;
    let direct = plan_command(&none, Some(Backend::Bubblewrap)).unwrap();
    assert!(!direct.enforced);
    assert_eq!(direct.argv, none.command);
}

#[test]
fn sandbox_policy_rejects_escapes_and_unmapped_kinds() {
    let dir = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let workspace = dir.path();
    fs::create_dir_all(workspace.join("sub")).unwrap();
    std::os::unix::fs::symlink(outside.path(), workspace.join("escape")).unwrap();

    let base = |requires: Vec<CapabilityRequest>| spec("bad", requires, SandboxMode::Required);
    let process = CapabilityRequest {
        kind: "process.exec".into(),
        scope: Some("$workspace".into()),
        max: None,
    };
    let read = CapabilityRequest {
        kind: "fs.read".into(),
        scope: Some("$workspace".into()),
        max: None,
    };

    assert!(matches!(
        build_policy(workspace, &base(vec![read.clone()])),
        Err(Error::Sandbox(_))
    ));
    let wildcard = CapabilityRequest {
        kind: "fs.read".into(),
        scope: Some("*".into()),
        max: None,
    };
    assert!(matches!(
        build_policy(workspace, &base(vec![process.clone(), wildcard])),
        Err(Error::Sandbox(_))
    ));
    let traversal = CapabilityRequest {
        kind: "fs.read".into(),
        scope: Some("$workspace/../outside".into()),
        max: None,
    };
    assert!(matches!(
        build_policy(workspace, &base(vec![process.clone(), traversal])),
        Err(Error::Sandbox(_))
    ));
    let symlink_escape = CapabilityRequest {
        kind: "fs.read".into(),
        scope: Some("$workspace/escape".into()),
        max: None,
    };
    assert!(matches!(
        build_policy(workspace, &base(vec![process.clone(), symlink_escape])),
        Err(Error::Sandbox(_))
    ));
    let unmapped = CapabilityRequest {
        kind: "secrets.read".into(),
        scope: Some("vault".into()),
        max: None,
    };
    assert!(matches!(
        build_policy(
            workspace,
            &base(vec![process.clone(), read.clone(), unmapped])
        ),
        Err(Error::Sandbox(_))
    ));

    let mut escaped_cwd = base(vec![process.clone(), read.clone()]);
    escaped_cwd.cwd = Some("escape".into());
    assert!(matches!(
        build_policy(workspace, &escaped_cwd),
        Err(Error::Sandbox(_))
    ));

    fs::write(workspace.join("run.sh"), b"#!/bin/sh\n").unwrap();
    let mut relative_exec = base(vec![
        CapabilityRequest {
            kind: "process.exec".into(),
            scope: Some("$workspace/sub".into()),
            max: None,
        },
        read,
    ]);
    relative_exec.command = vec!["./run.sh".into()];
    assert!(matches!(
        build_policy(workspace, &relative_exec),
        Err(Error::Sandbox(_))
    ));

    let mut net_scope = base(vec![
        process,
        CapabilityRequest {
            kind: "fs.read".into(),
            scope: Some("$workspace".into()),
            max: None,
        },
        CapabilityRequest {
            kind: "net.connect".into(),
            scope: Some("example.org:443".into()),
            max: None,
        },
    ]);
    net_scope.cwd = None;
    assert!(matches!(
        build_policy(workspace, &net_scope),
        Err(Error::Sandbox(_))
    ));
}

#[test]
fn executor_refuses_required_sandbox_and_auto_falls_back() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    kernel
        .grant("process.exec", Some("$workspace".into()), None)
        .unwrap();
    kernel
        .grant("fs.read", Some("$workspace".into()), None)
        .unwrap();
    let requires = vec![
        CapabilityRequest {
            kind: "process.exec".into(),
            scope: Some("$workspace".into()),
            max: None,
        },
        CapabilityRequest {
            kind: "fs.read".into(),
            scope: Some("$workspace".into()),
            max: None,
        },
    ];
    kernel
        .enqueue(spec("required", requires.clone(), SandboxMode::Required))
        .unwrap();
    let error = execute_next_with_backend(&mut kernel, 100, None).unwrap_err();
    assert!(matches!(error, Error::Sandbox(_)));
    let job = kernel.job("required").unwrap().clone();
    assert_eq!(job.state, JobState::Failed);
    assert!(job.last_error.unwrap().contains("required"));
    assert!(kernel.leases().is_empty());

    let mut auto = spec("auto", requires, SandboxMode::Auto);
    auto.command = vec!["sh".into(), "-c".into(), "printf sandboxed".into()];
    kernel.enqueue(auto).unwrap();
    let report = execute_next_with_backend(&mut kernel, 200, None)
        .unwrap()
        .unwrap();
    assert_eq!(report.job_id, "auto");
    assert_eq!(report.state, "succeeded");
    assert!(!report.sandbox_enforced);
    assert_eq!(report.sandbox, "none");
    assert!(report.sandbox_note.unwrap().contains("fell back"));
    let stdout_hash = strip_sha256_prefix(report.stdout.as_deref().unwrap());
    assert_eq!(kernel.cas().get(stdout_hash).unwrap(), b"sandboxed");
}

#[test]
fn workspace_is_separate_from_state_dir() {
    let state = tempdir().unwrap();
    let workspace = tempdir().unwrap();
    let sub = workspace.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let mut kernel = Kernel::open_with_workspace(state.path(), workspace.path()).unwrap();
    assert_eq!(kernel.dir(), state.path());
    assert_eq!(
        kernel.workspace(),
        fs::canonicalize(workspace.path()).unwrap().as_path()
    );
    let mut job = spec("cwd", Vec::new(), SandboxMode::None);
    job.cwd = Some("sub".into());
    job.command = vec!["sh".into(), "-c".into(), "pwd".into()];
    kernel.enqueue(job).unwrap();
    let report = execute_next_with_backend(&mut kernel, 100, None)
        .unwrap()
        .unwrap();
    assert_eq!(report.state, "succeeded");
    let hash = strip_sha256_prefix(report.stdout.as_deref().unwrap());
    let stdout = String::from_utf8(kernel.cas().get(hash).unwrap()).unwrap();
    assert_eq!(
        Path::new(stdout.trim()),
        fs::canonicalize(&sub).unwrap().as_path()
    );
    assert!(!state.path().join("sub").exists());
    assert!(state.path().join("events.jsonl").exists());
}

#[test]
fn executor_enforces_timeout_and_keeps_attempt_bundle() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    let mut job = spec("slow", Vec::new(), SandboxMode::None);
    job.command = vec!["sh".into(), "-c".into(), "sleep 5; printf done".into()];
    job.timeout_ms = Some(40);
    kernel.enqueue(job).unwrap();
    let started = Instant::now();
    let report = execute_next_with_backend(&mut kernel, 100, None)
        .unwrap()
        .unwrap();
    assert!(started.elapsed().as_secs() < 3);
    assert_eq!(report.state, "failed");
    assert_eq!(report.exit_code, None);
    assert!(report.error.unwrap().contains("timed out after 40 ms"));
    let job = kernel.job("slow").unwrap().clone();
    assert_eq!(job.attempts.len(), 1);
    assert_eq!(job.attempts[0].state, "failed");
    assert!(job.attempts[0].output.is_some());
    let output_hash = strip_sha256_prefix(job.attempts[0].output.as_deref().unwrap());
    let bundle: Value = serde_json::from_slice(&kernel.cas().get(output_hash).unwrap()).unwrap();
    assert_eq!(bundle["exitCode"], Value::Null);
}

#[test]
fn resource_limits_validate_and_apply() {
    use weft::scheduler::ResourceLimits;

    let parsed = weft::args::parse_job_add(
        &[
            "--id".into(),
            "cli-limits".into(),
            "--cpu-seconds".into(),
            "2".into(),
            "--memory-bytes".into(),
            "67108864".into(),
            "--file-size-bytes".into(),
            "1048576".into(),
            "--open-files".into(),
            "64".into(),
            "--processes".into(),
            "16".into(),
            "--".into(),
            "true".into(),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(
        parsed.limits,
        ResourceLimits {
            cpu_seconds: Some(2),
            memory_bytes: Some(67_108_864),
            file_size_bytes: Some(1_048_576),
            open_files: Some(64),
            processes: Some(16),
        }
    );
    let err = weft::args::parse_job_add(
        &[
            "--open-files".into(),
            "0".into(),
            "--".into(),
            "true".into(),
        ],
        &[],
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();

    let mut invalid = spec("bad-limit", Vec::new(), SandboxMode::None);
    invalid.limits = ResourceLimits {
        open_files: Some(0),
        ..Default::default()
    };
    let err = kernel.enqueue(invalid).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)));

    let mut output = spec("file-limit", Vec::new(), SandboxMode::None);
    output.command = vec![
        "sh".into(),
        "-c".into(),
        "dd if=/dev/zero of=big bs=1024 count=8".into(),
    ];
    output.limits = ResourceLimits {
        file_size_bytes: Some(1024),
        ..Default::default()
    };
    kernel.enqueue(output).unwrap();
    let report = execute_next_with_backend(&mut kernel, 100, None)
        .unwrap()
        .unwrap();
    assert_eq!(report.state, "failed");

    let mut fds = spec("fd-limit", Vec::new(), SandboxMode::None);
    fds.command = vec![
        "sh".into(),
        "-c".into(),
        "i=3; while [ $i -lt 64 ]; do eval \"exec $i</dev/null\"; i=$((i+1)); done".into(),
    ];
    fds.limits = ResourceLimits {
        open_files: Some(16),
        ..Default::default()
    };
    kernel.enqueue(fds).unwrap();
    let report = execute_next_with_backend(&mut kernel, 100, None)
        .unwrap()
        .unwrap();
    assert_eq!(report.state, "failed");
}

#[test]
fn attempt_history_survives_replay() {
    let dir = tempdir().unwrap();
    let mut job = spec("retry", Vec::new(), SandboxMode::None);
    job.max_attempts = 2;
    let output_a = format!("sha256:{}", "a".repeat(64));
    let output_b = format!("sha256:{}", "b".repeat(64));
    {
        let mut kernel = Kernel::open(dir.path()).unwrap();
        kernel.enqueue(job).unwrap();
        kernel.start_next(100).unwrap().unwrap();
        kernel
            .finish(
                "retry",
                JobOutcome {
                    success: false,
                    exit_code: Some(1),
                    output: Some(output_a.clone()),
                    error: Some("first".into()),
                },
                100,
            )
            .unwrap();
        kernel.start_next(100).unwrap().unwrap();
        let failed = kernel
            .finish(
                "retry",
                JobOutcome {
                    success: false,
                    exit_code: Some(2),
                    output: Some(output_b.clone()),
                    error: Some("second".into()),
                },
                101,
            )
            .unwrap();
        assert_eq!(failed.attempts.len(), 2);
        assert_eq!(
            failed.attempts[0].output.as_deref(),
            Some(output_a.as_str())
        );
    }
    let kernel = Kernel::open(dir.path()).unwrap();
    let job = kernel.job("retry").unwrap();
    assert_eq!(job.state, JobState::Failed);
    assert_eq!(job.attempts.len(), 2);
    assert_eq!(job.attempts[0].state, "retried");
    assert_eq!(job.attempts[0].output.as_deref(), Some(output_a.as_str()));
    assert_eq!(job.attempts[1].state, "failed");
    assert_eq!(job.attempts[1].output.as_deref(), Some(output_b.as_str()));
    kernel.verify().unwrap();
}

#[test]
fn targeted_job_execution_leaves_other_jobs_queued() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    let mut first = spec("first", Vec::new(), SandboxMode::None);
    first.command = vec!["sh".into(), "-c".into(), "printf first".into()];
    let mut second = spec("second", Vec::new(), SandboxMode::None);
    second.command = vec!["sh".into(), "-c".into(), "printf second".into()];
    kernel.enqueue(first).unwrap();
    kernel.enqueue(second).unwrap();
    let report = execute_job_with_backend(&mut kernel, "second", 100, None).unwrap();
    assert_eq!(report.job_id, "second");
    assert_eq!(report.state, "succeeded");
    assert_eq!(kernel.job("first").unwrap().state, JobState::Queued);
    assert_eq!(kernel.job("second").unwrap().state, JobState::Succeeded);
    assert!(kernel.start_job("second", 200).is_err());
    let report = execute_job_with_backend(&mut kernel, "first", 200, None).unwrap();
    assert_eq!(report.job_id, "first");
}

#[test]
fn cas_put_repairs_corrupt_object() {
    let dir = tempdir().unwrap();
    let cas = Cas::new(dir.path()).unwrap();
    let hash = cas.put(b"good").unwrap();
    let path = cas.path(&hash).unwrap();
    fs::write(&path, b"bad").unwrap();
    assert!(!cas.verify(&hash).unwrap());
    assert_eq!(cas.put(b"good").unwrap(), hash);
    assert_eq!(cas.get(&hash).unwrap(), b"good");
    assert!(cas.verify(&hash).unwrap());
}

#[test]
fn protocol_roundtrip_over_unix_socket() {
    let dir = tempdir().unwrap();
    let socket = dir.path().join("weft.sock");
    let kernel = Kernel::open(dir.path()).unwrap();
    let shared = Arc::new(Mutex::new(kernel));
    let listener = UnixListener::bind(&socket).unwrap();
    let handle = thread::spawn(move || {
        for _ in 0..7 {
            let (stream, _) = listener.accept().unwrap();
            let shared = Arc::clone(&shared);
            weft::server::handle_connection(stream, shared);
        }
    });

    let response = protocol::call(
        &socket,
        &Request::new(
            "cap.grant",
            json!({ "kind": "spend.usd", "scope": "ci", "max": 5.0 }),
        )
        .with_id(json!("r1")),
    )
    .unwrap();
    assert!(response.ok);
    assert_eq!(response.id, Some(json!("r1")));
    assert_eq!(response.into_result().unwrap()["id"], "cap-1");

    let job = json!({
        "id": "j1",
        "command": ["echo", "hi"],
        "requires": [{ "kind": "spend.usd", "scope": "ci", "max": 2.0 }],
        "sandbox": "none"
    });
    let added = protocol::call_value(&socket, "job.add", json!({ "job": job })).unwrap();
    assert_eq!(added["spec"]["id"], "j1");
    let started = protocol::call_value(&socket, "job.start", json!({ "now": 10 })).unwrap();
    assert_eq!(started["id"], "j1");
    let leases = protocol::call_value(&socket, "cap.leases", json!({})).unwrap();
    assert_eq!(leases[0]["job_id"], "j1");
    assert_eq!(leases[0]["amount"], 2.0);
    let verified = protocol::call_value(&socket, "verify", json!({})).unwrap();
    assert_eq!(verified["ok"], true);
    assert!(protocol::call_value(&socket, "no.such.op", json!({})).is_err());
    let error =
        protocol::call_value(&socket, "cap.grant", json!({ "kind": "spend.usd" })).unwrap_err();
    assert!(matches!(error, Error::Api { .. }));
    handle.join().unwrap();
}

#[test]
fn console_runs_commands_against_local_kernel() {
    let dir = tempdir().unwrap();
    let mut client = Client::open(dir.path(), None).unwrap();
    client
        .call(
            "cap.grant",
            json!({ "kind": "process.exec", "scope": "$workspace" }),
        )
        .unwrap();
    client
        .call(
            "cap.grant",
            json!({ "kind": "fs.read", "scope": "$workspace" }),
        )
        .unwrap();
    let script = "status\nadd --id c1 --sandbox none -- sh -c 'printf console'\nrun-next --now 100\njobs\nverify\nquit\n";
    let mut input = Cursor::new(script.as_bytes());
    let mut output = Vec::new();
    console::run_io(&mut client, &mut input, &mut output, false).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("\"events\":"));
    assert!(text.contains("\"job_id\": \"c1\""));
    assert!(text.contains("\"state\": \"succeeded\""));
    assert!(text.contains("\"ok\": true"));
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn daemon_binary_serves_remote_cli() {
    let dir = tempdir().unwrap();
    let dir_text = dir.path().to_string_lossy().into_owned();
    let socket = dir.path().join("weft.sock");
    let socket_text = socket.to_string_lossy().into_owned();
    let mut child = Command::new(env!("CARGO_BIN_EXE_weft"))
        .args(["--dir", &dir_text, "serve", "--socket", &socket_text])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(
        line.contains("listening"),
        "unexpected serve output: {line}"
    );
    let guard = ChildGuard(child);

    let run = |args: &[&str]| -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_weft"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "command failed: {:?}\nstderr: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let global = ["--dir", &dir_text, "--socket", &socket_text];

    let init = run(&[global[0], global[1], global[2], global[3], "init"]);
    assert_eq!(init["events"], 0);
    let grant = run(&[
        global[0],
        global[1],
        global[2],
        global[3],
        "cap",
        "grant",
        "--kind",
        "process.exec",
        "--scope",
        "$workspace",
    ]);
    assert_eq!(grant["id"], "cap-1");
    let job = run(&[
        global[0],
        global[1],
        global[2],
        global[3],
        "job",
        "add",
        "--id",
        "remote",
        "--sandbox",
        "none",
        "--",
        "sh",
        "-c",
        "printf remote",
    ]);
    assert_eq!(job["spec"]["id"], "remote");
    let report = run(&[
        global[0], global[1], global[2], global[3], "job", "run-next", "--now", "50",
    ]);
    assert_eq!(report["state"], "succeeded");
    let status = run(&[global[0], global[1], global[2], global[3], "status"]);
    assert_eq!(status["jobs"]["succeeded"], 1);
    let verified = run(&[global[0], global[1], global[2], global[3], "verify"]);
    assert_eq!(verified["ok"], true);
    assert!(verified["events"].as_u64().unwrap() >= 4);
    drop(guard);
}
