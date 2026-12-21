use std::fs;
use tempfile::tempdir;
use weft::capability::CapabilityRequest;
use weft::executor::execute_next;
use weft::hash::strip_sha256_prefix;
use weft::sandbox::SandboxMode;
use weft::scheduler::{JobOutcome, JobSpec, JobState};
use weft::{Error, Kernel};

fn spec(id: &str, priority: i32, requires: Vec<CapabilityRequest>) -> JobSpec {
    JobSpec {
        id: id.to_string(),
        command: vec!["echo".into(), id.into()],
        cwd: None,
        requires,
        priority,
        max_attempts: 1,
        retry_backoff_ms: 0,
        not_before_ms: None,
        inputs: Vec::new(),
        environment: Default::default(),
        sandbox: SandboxMode::Auto,
        timeout_ms: None,
        limits: Default::default(),
    }
}

#[test]
fn cas_roundtrip_and_dedupe() {
    let dir = tempdir().unwrap();
    let kernel = Kernel::open(dir.path()).unwrap();
    let h1 = kernel.cas().put(b"hello").unwrap();
    let h2 = kernel.cas().put(b"hello").unwrap();
    assert_eq!(h1, h2);
    assert!(kernel.cas().has(&format!("sha256:{h1}")));
    assert!(kernel.cas().has(&h1));
    assert_eq!(kernel.cas().get(&h1).unwrap(), b"hello");
    assert_eq!(kernel.cas().get(&format!("sha256:{h1}")).unwrap(), b"hello");
    assert!(kernel.cas().verify(&h1).unwrap());
    assert!(!kernel.cas().has("not-a-hash"));
    assert!(matches!(
        kernel.cas().get(&"f".repeat(64)),
        Err(Error::UnknownHash(_))
    ));
}

#[test]
fn capabilities_scope_budget_and_revocation() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();

    let read_grant = kernel
        .grant("fs.read", Some("$workspace/read".into()), None)
        .unwrap();
    assert_eq!(read_grant.id, "cap-1");
    let budget = kernel
        .grant("spend.usd", Some("ci".into()), Some(5.0))
        .unwrap();
    assert_eq!(budget.id, "cap-2");
    assert_eq!(budget.remaining, Some(5.0));

    let allowed = CapabilityRequest {
        kind: "fs.read".into(),
        scope: Some("$workspace/read/src".into()),
        max: None,
    };
    let boundary = CapabilityRequest {
        kind: "fs.read".into(),
        scope: Some("$workspace/reader".into()),
        max: None,
    };
    assert!(kernel
        .missing_requirements(std::slice::from_ref(&allowed))
        .is_empty());
    assert_eq!(kernel.missing_requirements(&[boundary]).len(), 1);

    let within = CapabilityRequest {
        kind: "spend.usd".into(),
        scope: Some("ci".into()),
        max: Some(4.0),
    };
    let above = CapabilityRequest {
        kind: "spend.usd".into(),
        scope: Some("ci".into()),
        max: Some(6.0),
    };
    assert!(kernel.missing_requirements(&[within]).is_empty());
    assert_eq!(kernel.missing_requirements(&[above]).len(), 1);

    let after = kernel.consume(&budget.id, 2.5).unwrap();
    assert_eq!(after.remaining, Some(2.5));
    assert!(matches!(
        kernel.consume(&budget.id, 3.0),
        Err(Error::CapabilityDenied { .. })
    ));

    let revoked = kernel.revoke_grant(&read_grant.id).unwrap();
    assert!(revoked.revoked);
    assert_eq!(kernel.missing_requirements(&[allowed]).len(), 1);
    assert!(matches!(
        kernel.grant("spend.usd", None, None),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn scheduler_priority_retry_replay_and_cancel() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    kernel
        .grant("fs.read", Some("$workspace".into()), None)
        .unwrap();

    let read_req = CapabilityRequest {
        kind: "fs.read".into(),
        scope: Some("$workspace/src".into()),
        max: None,
    };
    let mut low = spec("low", 0, vec![read_req]);
    low.max_attempts = 2;
    low.retry_backoff_ms = 100;
    kernel.enqueue(low).unwrap();
    kernel.enqueue(spec("high", 5, vec![])).unwrap();
    let blocked_req = CapabilityRequest {
        kind: "net.connect".into(),
        scope: Some("example.org:443".into()),
        max: None,
    };
    kernel
        .enqueue(spec("blocked", 10, vec![blocked_req]))
        .unwrap();
    assert!(kernel
        .blocked_reason("blocked")
        .unwrap()
        .unwrap()
        .contains("net.connect"));

    let first = kernel.start_next(1_000).unwrap().unwrap();
    assert_eq!(first.id, "high");
    assert_eq!(first.attempt, 1);
    let done = kernel
        .finish(
            "high",
            JobOutcome {
                success: true,
                exit_code: Some(0),
                output: None,
                error: None,
            },
            1_000,
        )
        .unwrap();
    assert_eq!(done.state, JobState::Succeeded);

    let second = kernel.start_next(1_000).unwrap().unwrap();
    assert_eq!(second.id, "low");
    assert_eq!(second.attempt, 1);
    let retried = kernel
        .finish(
            "low",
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
    assert_eq!(retried.not_before_ms, Some(1_100));
    assert_eq!(retried.last_error.as_deref(), Some("boom"));
    assert!(kernel.start_next(1_050).unwrap().is_none());

    let third = kernel.start_next(1_100).unwrap().unwrap();
    assert_eq!(third.id, "low");
    assert_eq!(third.attempt, 2);
    let failed = kernel
        .finish(
            "low",
            JobOutcome {
                success: false,
                exit_code: Some(2),
                output: None,
                error: None,
            },
            1_100,
        )
        .unwrap();
    assert_eq!(failed.state, JobState::Failed);
    assert!(matches!(
        kernel.finish(
            "low",
            JobOutcome {
                success: true,
                exit_code: Some(0),
                output: None,
                error: None
            },
            1_100
        ),
        Err(Error::InvalidState { .. })
    ));

    let cancelled = kernel
        .cancel("blocked", Some("no need".into()), 1_100)
        .unwrap();
    assert_eq!(cancelled.state, JobState::Cancelled);

    let head = kernel.head().to_string();
    let grants = kernel.grants();
    drop(kernel);
    let reopened = Kernel::open(dir.path()).unwrap();
    assert_eq!(reopened.head(), head);
    assert_eq!(reopened.jobs().len(), 3);
    assert_eq!(reopened.grants(), grants);
    assert_eq!(reopened.job("low").unwrap().state, JobState::Failed);
    assert_eq!(reopened.job("blocked").unwrap().state, JobState::Cancelled);
}

#[test]
fn tampered_event_log_is_rejected() {
    let dir = tempdir().unwrap();
    {
        let mut kernel = Kernel::open(dir.path()).unwrap();
        kernel.grant("fs.read", None, None).unwrap();
    }
    let path = dir.path().join("events.jsonl");
    let original = fs::read_to_string(&path).unwrap();
    let tampered = original.replace("fs.read", "fs.write");
    assert_ne!(original, tampered);
    fs::write(&path, tampered).unwrap();
    assert!(matches!(
        Kernel::open(dir.path()),
        Err(Error::CorruptLog { .. })
    ));
}

#[test]
fn executor_runs_and_stores_outputs() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    let job = JobSpec {
        id: "echo".into(),
        command: vec!["sh".into(), "-c".into(), "printf hello".into()],
        cwd: None,
        requires: Vec::new(),
        priority: 0,
        max_attempts: 1,
        retry_backoff_ms: 0,
        not_before_ms: None,
        inputs: Vec::new(),
        environment: Default::default(),
        sandbox: SandboxMode::None,
        timeout_ms: None,
        limits: Default::default(),
    };
    kernel.enqueue(job).unwrap();
    let report = execute_next(&mut kernel, 1_234).unwrap().unwrap();
    assert_eq!(report.job_id, "echo");
    assert_eq!(report.state, "succeeded");
    assert_eq!(report.exit_code, Some(0));
    let stdout_hash = strip_sha256_prefix(report.stdout.as_deref().unwrap());
    assert_eq!(kernel.cas().get(stdout_hash).unwrap(), b"hello");
    let output_hash = strip_sha256_prefix(report.output.as_deref().unwrap());
    let bundle: serde_json::Value =
        serde_json::from_slice(&kernel.cas().get(output_hash).unwrap()).unwrap();
    assert_eq!(bundle["exitCode"], 0);
    assert_eq!(kernel.job("echo").unwrap().state, JobState::Succeeded);
    assert!(execute_next(&mut kernel, 1_234).unwrap().is_none());
}
