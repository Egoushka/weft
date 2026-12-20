use crate::error::{Error, Result};
use crate::kernel::Kernel;
use crate::sandbox::{
    build_policy, detect_backend, plan_command, Backend, ExecutionPlan, SandboxMode,
};
use crate::scheduler::{JobOutcome, JobSpec};
use serde::Serialize;
use serde_json::json;
use std::path::Path;
use std::process::{Command, Stdio};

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

fn build_plan(workspace: &Path, spec: &JobSpec, backend: Option<Backend>) -> Result<ExecutionPlan> {
    match spec.sandbox {
        SandboxMode::None => Ok(ExecutionPlan {
            argv: spec.command.clone(),
            backend: None,
            enforced: false,
            note: Some("sandbox disabled".into()),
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
/// Policy refusals (unsupported capability kinds/scopes, or no backend in
/// `required` mode) fail the job and return the sandbox error rather than
/// leaving a running job with held leases.
pub fn execute_next(kernel: &mut Kernel, now_ms: u64) -> Result<Option<RunReport>> {
    execute_next_with_backend(kernel, now_ms, detect_backend())
}

/// Same as [`execute_next`], with an explicit backend choice. Passing `None`
/// simulates a host without bubblewrap or usable user namespaces.
pub fn execute_next_with_backend(
    kernel: &mut Kernel,
    now_ms: u64,
    backend: Option<Backend>,
) -> Result<Option<RunReport>> {
    let Some(started) = kernel.start_next(now_ms)? else {
        return Ok(None);
    };
    let spec = started.spec;
    let plan = match build_plan(kernel.dir(), &spec, backend) {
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

    let program = plan
        .argv
        .first()
        .ok_or_else(|| Error::InvalidInput("job command is empty".into()))?;
    let mut command = Command::new(program);
    command.args(&plan.argv[1..]);
    let working_dir = match &spec.cwd {
        Some(rel) => kernel.dir().join(rel),
        None => kernel.dir().to_path_buf(),
    };
    command.current_dir(working_dir);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());

    let (success, exit_code, stdout_bytes, stderr_bytes, error) = match command.output() {
        Ok(output) => {
            let success = output.status.success();
            let exit_code = output.status.code();
            let error = if success {
                None
            } else {
                Some(match exit_code {
                    Some(code) => format!("exit {code}"),
                    None => "terminated by signal".to_string(),
                })
            };
            (success, exit_code, output.stdout, output.stderr, error)
        }
        Err(e) => (
            false,
            None,
            Vec::new(),
            Vec::new(),
            Some(format!("spawn failed: {e}")),
        ),
    };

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
    Ok(Some(RunReport {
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
    }))
}
