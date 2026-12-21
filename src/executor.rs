use crate::error::{Error, Result};
use crate::kernel::Kernel;
use crate::sandbox::{
    build_policy, detect_backend, plan_command, Backend, ExecutionPlan, SandboxMode, DEFAULT_PATH,
};
use crate::scheduler::{JobOutcome, JobSpec, StartedJob};
use crate::secrets::SecretStore;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// What one executed job produced. The full stdout/stderr bytes live in the
/// CAS; the report and the job output point at their content hashes.
#[derive(Serialize, Debug, Clone)]
pub struct RunReport {
    pub job_id: String,
    pub attempt: u32,
    pub state: String,
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
    pub output: Option<String>,
    pub sandbox: String,
    pub sandbox_enforced: bool,
    pub sandbox_note: Option<String>,
    pub error: Option<String>,
}

type CommandResult = (bool, Option<i32>, Vec<u8>, Vec<u8>, Option<String>);

fn read_pipe<R: Read + Send + 'static>(pipe: Option<R>) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    })
}

fn terminate_process_group(child: &mut Child) {
    let pgid = child.id() as i32;
    // Every job runs as the leader of its own process group, so a shell's
    // children cannot outlive a timeout or keep the output pipes open.
    unsafe {
        libc::kill(-pgid, libc::SIGKILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_command(mut command: Command, timeout_ms: Option<u64>) -> CommandResult {
    command.process_group(0);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            return (
                false,
                None,
                Vec::new(),
                Vec::new(),
                Some(format!("spawn failed: {error}")),
            )
        }
    };
    let stdout = read_pipe(child.stdout.take());
    let stderr = read_pipe(child.stderr.take());

    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => {
                terminate_process_group(&mut child);
                break None;
            }
        }
        if timeout_ms.is_some() && deadline.is_some_and(|at| Instant::now() >= at) {
            timed_out = true;
            terminate_process_group(&mut child);
            break None;
        }
        thread::sleep(Duration::from_millis(5));
    };
    let stdout_bytes = stdout.join().unwrap_or_default();
    let stderr_bytes = stderr.join().unwrap_or_default();

    match status {
        Some(status) if status.success() => (true, status.code(), stdout_bytes, stderr_bytes, None),
        Some(status) => {
            let exit_code = status.code();
            let error = match exit_code {
                Some(code) => format!("exit {code}"),
                None => "terminated by signal".to_string(),
            };
            (false, exit_code, stdout_bytes, stderr_bytes, Some(error))
        }
        None if timed_out => {
            let ms = timeout_ms.unwrap_or_default();
            (
                false,
                None,
                stdout_bytes,
                stderr_bytes,
                Some(format!("timed out after {ms} ms")),
            )
        }
        None => (
            false,
            None,
            stdout_bytes,
            stderr_bytes,
            Some("failed to wait for child".into()),
        ),
    }
}

fn apply_environment(command: &mut Command, declared: &BTreeMap<String, String>) {
    command.env_clear();
    if !declared.contains_key("PATH") {
        command.env("PATH", DEFAULT_PATH);
    }
    for (name, value) in declared {
        command.env(name, value);
    }
}

fn build_plan(workspace: &Path, spec: &JobSpec, backend: Option<Backend>) -> Result<ExecutionPlan> {
    match spec.sandbox {
        SandboxMode::None => Ok(ExecutionPlan {
            argv: spec.command.clone(),
            backend: None,
            enforced: false,
            note: Some("sandbox disabled".into()),
            landlock: None,
        }),
        SandboxMode::Auto | SandboxMode::Required => {
            let policy = build_policy(workspace, spec)?;
            plan_command(&policy, backend)
        }
    }
}

/// Start the next eligible job, reserve its budget leases, run its argv under
/// the job's sandbox mode, store stdout/stderr and a result bundle in the CAS,
/// and record the outcome in the event log.
///
/// Policy refusals (unsupported capability kinds/scopes, missing secrets, or
/// no backend in `required` mode) fail the job and return the error rather
/// than leaving a running job with held leases.
pub fn execute_next(kernel: &mut Kernel, now_ms: u64) -> Result<Option<RunReport>> {
    execute_next_with(kernel, now_ms, detect_backend(), &SecretStore::from_env())
}

/// Same as [`execute_next`], with an explicit backend choice. Passing `None`
/// simulates a host without bubblewrap or usable user namespaces.
pub fn execute_next_with_backend(
    kernel: &mut Kernel,
    now_ms: u64,
    backend: Option<Backend>,
) -> Result<Option<RunReport>> {
    execute_next_with(kernel, now_ms, backend, &SecretStore::from_env())
}

/// Same as [`execute_next`], resolving secret references from `secrets`.
pub fn execute_next_with_secrets(
    kernel: &mut Kernel,
    now_ms: u64,
    secrets: &SecretStore,
) -> Result<Option<RunReport>> {
    execute_next_with(kernel, now_ms, detect_backend(), secrets)
}

pub fn execute_next_with(
    kernel: &mut Kernel,
    now_ms: u64,
    backend: Option<Backend>,
    secrets: &SecretStore,
) -> Result<Option<RunReport>> {
    let Some(started) = kernel.start_next(now_ms)? else {
        return Ok(None);
    };
    execute_started(kernel, started, now_ms, backend, secrets).map(Some)
}

/// Start and execute one named queued job, leaving other queued jobs alone.
pub fn execute_job(kernel: &mut Kernel, id: &str, now_ms: u64) -> Result<RunReport> {
    execute_job_with(
        kernel,
        id,
        now_ms,
        detect_backend(),
        &SecretStore::from_env(),
    )
}

/// Same as [`execute_job`], with an explicit sandbox backend choice.
pub fn execute_job_with_backend(
    kernel: &mut Kernel,
    id: &str,
    now_ms: u64,
    backend: Option<Backend>,
) -> Result<RunReport> {
    execute_job_with(kernel, id, now_ms, backend, &SecretStore::from_env())
}

/// Same as [`execute_job`], resolving secret references from `secrets`.
pub fn execute_job_with_secrets(
    kernel: &mut Kernel,
    id: &str,
    now_ms: u64,
    secrets: &SecretStore,
) -> Result<RunReport> {
    execute_job_with(kernel, id, now_ms, detect_backend(), secrets)
}

pub fn execute_job_with(
    kernel: &mut Kernel,
    id: &str,
    now_ms: u64,
    backend: Option<Backend>,
    secrets: &SecretStore,
) -> Result<RunReport> {
    let started = kernel.start_job(id, now_ms)?;
    execute_started(kernel, started, now_ms, backend, secrets)
}

fn execute_started(
    kernel: &mut Kernel,
    started: StartedJob,
    now_ms: u64,
    backend: Option<Backend>,
    secrets: &SecretStore,
) -> Result<RunReport> {
    let spec = started.spec;
    let plan = match build_plan(kernel.workspace(), &spec, backend) {
        Ok(plan) => plan,
        Err(error) => {
            let message = error.to_string();
            kernel.finish(
                &started.id,
                JobOutcome {
                    success: false,
                    exit_code: None,
                    output: None,
                    error: Some(message),
                },
                now_ms,
            )?;
            return Err(error);
        }
    };
    let environment = match secrets.resolve_bindings(&spec.environment) {
        Ok(environment) => environment,
        Err(error) => {
            let message = error.to_string();
            kernel.finish(
                &started.id,
                JobOutcome {
                    success: false,
                    exit_code: None,
                    output: None,
                    error: Some(message),
                },
                now_ms,
            )?;
            return Err(error);
        }
    };

    let program = plan
        .argv
        .first()
        .ok_or_else(|| Error::InvalidInput("job command is empty".into()))?;
    let mut command = Command::new(program);
    command.args(&plan.argv[1..]);
    apply_environment(&mut command, &environment);
    let working_dir = match &spec.cwd {
        Some(rel) => kernel.workspace().join(rel),
        None => kernel.workspace().to_path_buf(),
    };
    command.current_dir(working_dir);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let limits = spec.limits.clone();
    let has_limits = !limits.is_empty();
    if plan.landlock.is_some() || has_limits {
        let landlock = plan.landlock.clone();
        // SAFETY: `apply_landlock` and `ResourceLimits::apply` only invoke
        // async-signal-safe syscalls and close every descriptor opened.
        unsafe {
            command.pre_exec(move || {
                if let Some(landlock) = &landlock {
                    crate::sandbox::apply_landlock(landlock)?;
                }
                if has_limits {
                    limits.apply()?;
                }
                Ok(())
            });
        }
    }

    let (success, exit_code, stdout_bytes, stderr_bytes, error) =
        run_command(command, spec.timeout_ms);

    let stdout_hash = kernel.cas().put(&stdout_bytes)?;
    let stderr_hash = kernel.cas().put(&stderr_bytes)?;
    let backend_label = plan.backend_label();
    let bundle = json!({
        "exitCode": exit_code,
        "stdout": format!("sha256:{stdout_hash}"),
        "stderr": format!("sha256:{stderr_hash}"),
        "sandbox": {
            "backend": &backend_label,
            "enforced": plan.enforced,
            "note": &plan.note
        }
    });
    let output_hash = kernel.cas().put(&serde_json::to_vec(&bundle)?)?;

    let outcome = JobOutcome {
        success,
        exit_code,
        output: Some(format!("sha256:{output_hash}")),
        error: error.clone(),
    };
    let job = kernel.finish(&started.id, outcome, now_ms)?;
    Ok(RunReport {
        job_id: started.id,
        attempt: started.attempt,
        state: job.state.as_str().to_string(),
        exit_code,
        stdout: Some(format!("sha256:{stdout_hash}")),
        stderr: Some(format!("sha256:{stderr_hash}")),
        output: Some(format!("sha256:{output_hash}")),
        sandbox: backend_label,
        sandbox_enforced: plan.enforced,
        sandbox_note: plan.note,
        error,
    })
}
