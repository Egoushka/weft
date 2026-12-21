use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::tempdir;
use weft::executor::{execute_job_with_secrets, execute_next_with_backend};
use weft::hash::strip_sha256_prefix;
use weft::sandbox::SandboxMode;
use weft::scheduler::{EnvironmentBinding, JobSpec, JobState};
use weft::secrets::SecretStore;
use weft::{Kernel, Result};

fn job(id: &str, script: &str, environment: BTreeMap<String, EnvironmentBinding>) -> JobSpec {
    JobSpec {
        id: id.to_string(),
        command: vec!["sh".into(), "-c".into(), script.into()],
        cwd: None,
        requires: Vec::new(),
        priority: 0,
        max_attempts: 1,
        retry_backoff_ms: 0,
        not_before_ms: None,
        inputs: Vec::new(),
        environment,
        sandbox: SandboxMode::None,
        timeout_ms: None,
        limits: Default::default(),
    }
}

fn env(bindings: &[(&str, EnvironmentBinding)]) -> BTreeMap<String, EnvironmentBinding> {
    bindings
        .iter()
        .map(|(name, binding)| ((*name).to_string(), binding.clone()))
        .collect()
}

fn read_stdout(kernel: &Kernel, report: &weft::executor::RunReport) -> String {
    let hash = strip_sha256_prefix(report.stdout.as_deref().unwrap());
    let bytes = kernel.cas().get(hash).unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn declared_environment_and_secret_resolution_reach_only_the_child() -> Result<()> {
    let dir = tempdir().unwrap();
    let secrets_dir = dir.path().join("secrets");
    fs::create_dir_all(&secrets_dir)?;
    let secret_path = secrets_dir.join("demo.token");
    fs::write(&secret_path, "s3cr3t-value\n")?;
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))?;

    let mut kernel = Kernel::open(dir.path().join("state"))?;
    kernel.enqueue(job(
        "env",
        "printf '%s:%s:%s' \"$GREETING\" \"$TOKEN\" \"${HOME-unset}\"",
        env(&[
            (
                "GREETING",
                EnvironmentBinding::Value {
                    value: "hello".into(),
                },
            ),
            (
                "TOKEN",
                EnvironmentBinding::Secret {
                    secret: "demo.token".into(),
                },
            ),
        ]),
    ))?;

    let serialized = serde_json::to_string(kernel.job("env").unwrap())?;
    assert!(
        serialized.contains("\"secret\":\"demo.token\""),
        "{serialized}"
    );
    assert!(!serialized.contains("s3cr3t-value"), "{serialized}");

    let store = SecretStore::new(Some(secrets_dir));
    let report = execute_job_with_secrets(&mut kernel, "env", 100, &store)?;
    assert_eq!(report.state, "succeeded");
    let stdout = read_stdout(&kernel, &report);
    assert_eq!(stdout, "hello:s3cr3t-value:unset");
    assert!(!serde_json::to_string(&report)?.contains("s3cr3t-value"));
    assert!(!fs::read_to_string(dir.path().join("state/events.jsonl"))?.contains("s3cr3t-value"));
    Ok(())
}

#[test]
fn missing_secret_fails_before_spawn_and_names_only_the_secret() -> Result<()> {
    let dir = tempdir().unwrap();
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace)?;
    let mut kernel = Kernel::open_with_workspace(dir.path().join("state"), &workspace)?;
    kernel.enqueue(job(
        "missing",
        "touch marker",
        env(&[(
            "TOKEN",
            EnvironmentBinding::Secret {
                secret: "missing.token".into(),
            },
        )]),
    ))?;

    let error = execute_job_with_secrets(
        &mut kernel,
        "missing",
        100,
        &SecretStore::new(Some(dir.path().join("empty-secrets"))),
    )
    .unwrap_err();
    let message = error.to_string();
    assert!(message.contains("missing.token"), "{message}");
    assert!(!workspace.join("marker").exists());
    let failed = kernel.job("missing").unwrap();
    assert_eq!(failed.state, JobState::Failed);
    assert!(failed
        .last_error
        .as_deref()
        .unwrap()
        .contains("missing.token"));
    assert!(failed.leases.is_empty());
    Ok(())
}

#[test]
fn invalid_environment_bindings_are_rejected() -> Result<()> {
    let dir = tempdir().unwrap();
    let mut kernel = Kernel::open(dir.path())?;
    let mut bad = job(
        "bad",
        "true",
        env(&[("1BAD", EnvironmentBinding::Value { value: "x".into() })]),
    );
    bad.sandbox = SandboxMode::Auto;
    assert!(kernel.enqueue(bad).is_err());

    let mut bad_secret = job(
        "bad-secret",
        "true",
        env(&[(
            "TOKEN",
            EnvironmentBinding::Secret {
                secret: "../escape".into(),
            },
        )]),
    );
    bad_secret.sandbox = SandboxMode::Auto;
    assert!(kernel.enqueue(bad_secret).is_err());

    let store = SecretStore::new(None);
    assert!(store.resolve("bad/name").is_err());
    let report = execute_next_with_backend(&mut kernel, 100, None)?;
    assert!(report.is_none());
    Ok(())
}
