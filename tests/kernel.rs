use std::fs;
use tempfile::tempdir;
use weft::capability::CapabilityRequest;
use weft::executor::execute_next;
use weft::hash::strip_sha256_prefix;
use weft::models::{ModelSpec, TracePrivacy, TraceRecord};
use weft::ops;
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

const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn model_spec(id: &str, role: &str, status: &str) -> ModelSpec {
    ModelSpec {
        id: id.into(),
        name: id.into(),
        version: "0.1.0".into(),
        role: role.into(),
        status: status.into(),
        artifact_digest: format!("sha256:{DIGEST_A}"),
        card_digest: format!("sha256:{DIGEST_B}"),
    }
}

fn trace_record(id: &str, role: &str, verified: bool, cost: f64) -> TraceRecord {
    TraceRecord {
        id: id.into(),
        at: "2026-12-21T10:00:00Z".into(),
        role: role.into(),
        model: "scout-no-tool".into(),
        action: "route.next".into(),
        label: "no_tool".into(),
        score: 0.97,
        abstained: false,
        source: "reflex".into(),
        latency_ms: 0.02,
        verified,
        accepted: Some(verified),
        cost_usd: cost,
        prompt_digest: DIGEST_A.into(),
        proof_digest: Some(DIGEST_B.into()),
        digest: None,
        privacy: TracePrivacy {
            label: "local".into(),
            egress: "none".into(),
        },
    }
}

#[test]
fn model_registry_promote_rollback_demote_and_replay() {
    let dir = tempdir().unwrap();
    {
        let mut kernel = Kernel::open(dir.path()).unwrap();
        let first = kernel
            .register_model(model_spec("scout-a", "scout", "candidate"))
            .unwrap();
        assert_eq!(first.status, "candidate");
        assert_eq!(first.registered_seq, 1);
        assert_eq!(first.artifact_digest, format!("sha256:{DIGEST_A}"));
        kernel
            .register_model(model_spec("scout-b", "scout", "shadow"))
            .unwrap();

        assert!(matches!(
            kernel.register_model(model_spec("scout-a", "scout", "candidate")),
            Err(Error::Duplicate(_))
        ));
        let mut bad = model_spec("scout-c", "scout", "candidate");
        bad.role = "chatbot".into();
        assert!(matches!(
            kernel.register_model(bad),
            Err(Error::InvalidInput(_))
        ));
        let mut bad = model_spec("scout-c", "scout", "candidate");
        bad.artifact_digest = "sha256:not-hex".into();
        assert!(matches!(
            kernel.register_model(bad),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            kernel.register_model(model_spec("scout-d", "scout", "active")),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            kernel.stage_model("missing", "shadow"),
            Err(Error::UnknownModel(_))
        ));
        assert!(matches!(
            kernel.stage_model("scout-a", "active"),
            Err(Error::InvalidInput(_))
        ));

        assert_eq!(
            kernel.stage_model("scout-a", "shadow").unwrap().status,
            "shadow"
        );
        assert_eq!(
            kernel.stage_model("scout-a", "canary").unwrap().status,
            "canary"
        );
        let first_active = kernel
            .promote_model("scout-a", Some("golden gate passed".into()))
            .unwrap();
        assert_eq!(first_active.status, "active");
        assert_eq!(
            kernel.pointers().get("scout").map(String::as_str),
            Some("scout-a")
        );
        assert!(kernel.model_history("scout").is_empty());
        assert!(matches!(
            kernel.promote_model("scout-a", None),
            Err(Error::InvalidInput(_))
        ));

        let second_active = kernel.promote_model("scout-b", None).unwrap();
        assert_eq!(second_active.status, "active");
        assert_eq!(kernel.model("scout-a").unwrap().status, "retired");
        assert_eq!(
            kernel.pointers().get("scout").map(String::as_str),
            Some("scout-b")
        );
        assert_eq!(kernel.model_history("scout"), vec!["scout-a".to_string()]);
        assert!(matches!(
            kernel.promote_model("scout-a", None),
            Err(Error::InvalidInput(_))
        ));

        let rolled = kernel
            .rollback_model("scout", Some("sentinel regression".into()))
            .unwrap();
        assert_eq!(rolled.id, "scout-a");
        assert_eq!(rolled.status, "active");
        assert_eq!(rolled.reason.as_deref(), Some("sentinel regression"));
        assert_eq!(kernel.model("scout-b").unwrap().status, "retired");
        assert_eq!(
            kernel.pointers().get("scout").map(String::as_str),
            Some("scout-a")
        );
        assert!(matches!(
            kernel.rollback_model("scout", None),
            Err(Error::InvalidInput(_))
        ));

        let demoted = kernel
            .demote_model("scout-a", Some("sentinel auto-demote".into()))
            .unwrap();
        assert_eq!(demoted.status, "failed");
        assert!(!kernel.pointers().contains_key("scout"));
        assert!(matches!(
            kernel.demote_model("scout-a", None),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            kernel.rollback_model("scout", None),
            Err(Error::InvalidInput(_))
        ));
        let kinds: Vec<&str> = kernel.events().iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "model.registered",
                "model.registered",
                "model.staged",
                "model.staged",
                "model.promoted",
                "model.promoted",
                "model.rolled_back",
                "model.demoted",
            ]
        );
        assert_eq!(kernel.verify().unwrap(), 8);
        let head = kernel.head().to_string();
        let events = kernel.events().len();
        drop(kernel);

        let reopened = Kernel::open(dir.path()).unwrap();
        assert_eq!(reopened.head(), head);
        assert_eq!(reopened.events().len(), events);
        assert_eq!(reopened.models().len(), 2);
        assert_eq!(reopened.model("scout-a").unwrap().status, "failed");
        assert_eq!(reopened.model("scout-b").unwrap().status, "retired");
        assert!(reopened.pointers().is_empty());
    }
}

#[test]
fn trace_records_stats_filters_and_replay() {
    let dir = tempdir().unwrap();
    {
        let mut kernel = Kernel::open(dir.path()).unwrap();
        let saved = kernel
            .record_trace(trace_record("trace-1", "scout", true, 0.0))
            .unwrap();
        assert_eq!(saved.prompt_digest, format!("sha256:{DIGEST_A}"));
        kernel
            .record_trace(trace_record("trace-2", "scout", false, 0.25))
            .unwrap();
        kernel
            .record_trace(trace_record("trace-3", "critic", true, 1.5))
            .unwrap();
        assert!(matches!(
            kernel.record_trace(trace_record("trace-1", "scout", true, 0.0)),
            Err(Error::Duplicate(_))
        ));
        let mut bad = trace_record("trace-4", "scout", true, 0.0);
        bad.score = 1.5;
        assert!(matches!(
            kernel.record_trace(bad),
            Err(Error::InvalidInput(_))
        ));
        let mut bad = trace_record("trace-4", "scout", true, 0.0);
        bad.privacy.egress = "internet".into();
        assert!(matches!(
            kernel.record_trace(bad),
            Err(Error::InvalidInput(_))
        ));

        let stats = ops::dispatch(&mut kernel, "trace.stats", serde_json::json!({})).unwrap();
        assert_eq!(stats["total"], 3);
        assert_eq!(stats["verified"], 2);
        assert_eq!(stats["abstained"], 0);
        assert_eq!(stats["byRole"]["scout"], 2);
        assert_eq!(stats["byRole"]["critic"], 1);
        assert_eq!(stats["byLabel"]["no_tool"], 3);
        assert!((stats["costUsd"].as_f64().unwrap() - 1.75).abs() < 1e-9);

        let scouts = ops::dispatch(
            &mut kernel,
            "trace.list",
            serde_json::json!({ "role": "scout", "verified": true }),
        )
        .unwrap();
        assert_eq!(scouts.as_array().unwrap().len(), 1);
        assert_eq!(scouts[0]["id"], "trace-1");
        let limited =
            ops::dispatch(&mut kernel, "trace.list", serde_json::json!({ "limit": 2 })).unwrap();
        assert_eq!(limited.as_array().unwrap().len(), 2);
        let shown = ops::dispatch(
            &mut kernel,
            "trace.show",
            serde_json::json!({ "id": "trace-3" }),
        )
        .unwrap();
        assert_eq!(shown["role"], "critic");
        assert!(matches!(
            ops::dispatch(
                &mut kernel,
                "trace.show",
                serde_json::json!({ "id": "missing" })
            ),
            Err(Error::UnknownTrace(_))
        ));

        let model_result = ops::dispatch(
            &mut kernel,
            "model.register",
            serde_json::json!({ "spec": model_spec("scout-ops", "scout", "shadow") }),
        )
        .unwrap();
        assert_eq!(model_result["status"], "shadow");
        let shown_model = ops::dispatch(
            &mut kernel,
            "model.show",
            serde_json::json!({ "id": "scout-ops" }),
        )
        .unwrap();
        assert_eq!(shown_model["active"], false);
        assert_eq!(shown_model["model"]["id"], "scout-ops");

        drop(kernel);
        let reopened = Kernel::open(dir.path()).unwrap();
        assert_eq!(reopened.traces().len(), 3);
        assert_eq!(reopened.trace("trace-2").unwrap().cost_usd, 0.25);
        assert_eq!(reopened.model("scout-ops").unwrap().status, "shadow");
        assert_eq!(reopened.verify().unwrap(), reopened.events().len());
    }
}

#[test]
fn model_capabilities_and_gpu_rent_cap() {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path()).unwrap();
    assert!(matches!(
        kernel.grant("gpu.rent", None, None),
        Err(Error::InvalidInput(_))
    ));
    let grant = kernel
        .grant("gpu.rent", Some("rentals/a6000".into()), Some(1.5))
        .unwrap();
    assert_eq!(grant.remaining, Some(1.5));
    let req = CapabilityRequest {
        kind: "gpu.rent".into(),
        scope: Some("rentals/a6000".into()),
        max: Some(1.0),
    };
    assert!(kernel.missing_requirements(&[req]).is_empty());
    let too_high = CapabilityRequest {
        kind: "gpu.rent".into(),
        scope: Some("rentals/a6000".into()),
        max: Some(2.0),
    };
    assert_eq!(kernel.missing_requirements(&[too_high]).len(), 1);

    let infer = CapabilityRequest {
        kind: "model.infer".into(),
        scope: Some("models/scout".into()),
        max: None,
    };
    kernel
        .grant("model.infer", Some("models".into()), None)
        .unwrap();
    assert!(kernel.missing_requirements(&[infer]).is_empty());
    kernel
        .grant("model.train", Some("foundry".into()), None)
        .unwrap();
    kernel
        .grant("dataset.read", Some("traces".into()), None)
        .unwrap();
}
