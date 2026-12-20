use crate::error::Result;
use crate::kernel::Kernel;
use crate::scheduler::JobOutcome;
use serde::Serialize;
use serde_json::json;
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
}

/// Start the next eligible job, run its argv as a child process, store its
/// streams in the CAS, and record the outcome in the event log.
///
/// OS-1 checks capability requirements before starting; it does not yet
/// sandbox the child (OS-2 will put executions behind a host adapter / WASM).
pub fn execute_next(kernel: &mut Kernel, now_ms: u64) -> Result<Option<RunReport>> {
    let Some(started) = kernel.start_next(now_ms)? else {
        return Ok(None);
    };
    let spec = started.spec;
    let mut command = Command::new(&spec.command[0]);
    command.args(&spec.command[1..]);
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
    let bundle = json!({
        "exitCode": exit_code,
        "stdout": format!("sha256:{stdout_hash}"),
        "stderr": format!("sha256:{stderr_hash}")
    });
    let output_hash = kernel.cas().put(&serde_json::to_vec(&bundle)?)?;

    let outcome = JobOutcome {
        success,
        exit_code,
        output: Some(format!("sha256:{output_hash}")),
        error,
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
    }))
}
