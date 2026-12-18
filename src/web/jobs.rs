use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub target: String,
    pub status: JobStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub exit_code: Option<i32>,
    pub pid: Option<u32>,
    pub logs: Vec<String>,
    pub report: Option<serde_json::Value>,
    pub out_path: Option<PathBuf>,
}

impl Job {
    pub fn new(id: String, target: String) -> Self {
        Self {
            id,
            target,
            status: JobStatus::Queued,
            started_at: chrono_now(),
            finished_at: None,
            exit_code: None,
            pid: None,
            logs: Vec::new(),
            report: None,
            out_path: None,
        }
    }
}

fn chrono_now() -> String {
    // Simple timestamp without extra deps.
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}", secs)
}

pub async fn run_job(
    state: crate::web::state::AppState,
    job_id: String,
    _target: String,
    args: Vec<String>,
) {
    // Mark running.
    {
        let mut jobs = state.jobs.lock().await;
        if let Some(j) = jobs.get_mut(&job_id) {
            j.status = JobStatus::Running;
        }
    }

    let out_dir = std::env::temp_dir().join("deepdive-web");
    let _ = std::fs::create_dir_all(&out_dir);
    let out_path = out_dir.join(format!("{}.json", job_id));

    let mut cmd_args = args.clone();
    cmd_args.push("--format".to_string());
    cmd_args.push("json".to_string());
    cmd_args.push("--out".to_string());
    cmd_args.push(out_path.to_string_lossy().to_string());

    let mut child = match Command::new(&state.binary)
        .args(&cmd_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let mut jobs = state.jobs.lock().await;
            if let Some(j) = jobs.get_mut(&job_id) {
                j.status = JobStatus::Failed;
                j.logs.push(format!("failed to spawn: {}", e));
            }
            return;
        }
    };

    if let Some(pid) = child.id() {
        let mut jobs = state.jobs.lock().await;
        if let Some(j) = jobs.get_mut(&job_id) {
            j.pid = Some(pid);
        }
    }

    // Stream stdout
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout).lines();
        let jobs = state.jobs.clone();
        let jid = job_id.clone();
        tokio::spawn(async move {
            while let Ok(Some(line)) = reader.next_line().await {
                let mut jobs = jobs.lock().await;
                if let Some(j) = jobs.get_mut(&jid) {
                    j.logs.push(line);
                }
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let mut reader = BufReader::new(stderr).lines();
        let jobs = state.jobs.clone();
        let jid = job_id.clone();
        tokio::spawn(async move {
            while let Ok(Some(line)) = reader.next_line().await {
                let mut jobs = jobs.lock().await;
                if let Some(j) = jobs.get_mut(&jid) {
                    j.logs.push(format!("[stderr] {}", line));
                }
            }
        });
    }

    let status = child.wait().await;
    let exit_code = status.ok().and_then(|s| s.code());

    // Read report
    let report = std::fs::read_to_string(&out_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    let mut jobs = state.jobs.lock().await;
    if let Some(j) = jobs.get_mut(&job_id) {
        j.exit_code = exit_code;
        j.report = report;
        j.out_path = Some(out_path);
        j.finished_at = Some(chrono_now());
        if j.status != JobStatus::Cancelled {
            j.status = if exit_code == Some(0) || exit_code == Some(1) || exit_code == Some(2) {
                JobStatus::Completed
            } else {
                JobStatus::Failed
            };
        }
    }
}
