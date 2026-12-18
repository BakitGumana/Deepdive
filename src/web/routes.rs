use axum::{
    extract::{Multipart, Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use serde::Deserialize;

use crate::web::jobs::{run_job, Job, JobStatus};
use crate::web::state::AppState;

#[derive(Deserialize, Default)]
pub struct ScanRequest {
    pub target: String,
    #[serde(default)]
    pub deep: bool,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub intel: bool,
    #[serde(default)]
    pub min_severity: Option<String>,
    #[serde(default)]
    pub fail_on: Option<String>,
    #[serde(default)]
    pub baseline_job: Option<String>,
}

fn build_args(req: &ScanRequest) -> Vec<String> {
    let mut args = Vec::new();
    if req.target.starts_with("http://") || req.target.starts_with("https://") {
        args.push("audit".to_string());
    } else {
        args.push("scan".to_string());
    }
    args.push(req.target.clone());
    if req.deep {
        args.push("--deep".to_string());
    }
    if req.sandbox {
        args.push("--sandbox".to_string());
    }
    if req.offline {
        args.push("--offline".to_string());
    }
    if req.intel {
        args.push("--intel".to_string());
    }
    if let Some(ms) = &req.min_severity {
        args.push("--min-severity".to_string());
        args.push(ms.clone());
    }
    if let Some(fo) = &req.fail_on {
        if !fo.is_empty() {
            args.push("--fail-on".to_string());
            args.push(fo.clone());
        }
    }
    args
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/health", get(health))
        .route("/api/scan", post(scan))
        .route("/api/upload", post(upload))
        .route("/api/jobs", get(list_jobs))
        .route("/api/jobs/:id", get(get_job))
        .route("/api/jobs/:id", delete(cancel_job))
        .route("/api/shutdown", post(shutdown))
        // SSE removed in favor of polling /api/jobs/:id
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .with_state(state)
}

async fn auth_middleware(
    State(state): State<AppState>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if let Some(token) = &state.token {
        let auth = req
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("");
        if auth != format!("Bearer {}", token) {
            return (axum::http::StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
    }
    next.run(req).await
}

async fn index() -> (StatusCode, axum::response::Html<&'static str>) {
    // Embedded at compile time.
    (
        StatusCode::OK,
        axum::response::Html(include_str!("../../web/index.html")),
    )
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn scan(
    State(state): State<AppState>,
    Json(req): Json<ScanRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    prune_jobs_async(&state).await;
    let id = uuid_simple();
    let job = Job::new(id.clone(), req.target.clone());
    {
        let mut jobs = state.jobs.lock().await;
        jobs.insert(id.clone(), job);
    }
    let mut args = build_args(&req);
    if let Some(bid) = &req.baseline_job {
        let jobs = state.jobs.lock().await;
        if let Some(j) = jobs.get(bid) {
            if let Some(p) = &j.out_path {
                args.push("--baseline".to_string());
                args.push(p.to_string_lossy().to_string());
            }
        }
    }
    let state_clone = state.clone();
    let id_clone = id.clone();
    let target = req.target.clone();
    tokio::spawn(async move {
        run_job(state_clone, id_clone, target, args).await;
    });
    Ok(Json(serde_json::json!({ "job_id": id })))
}

async fn upload(
    State(state): State<AppState>,
    mut multipart: Multipart,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let dir = std::env::temp_dir().join("deepdive-web-uploads");
    let _ = std::fs::create_dir_all(&dir);
    let mut saved: Option<std::path::PathBuf> = None;
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field
            .file_name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "upload.bin".to_string());
        let path = dir.join(name);
        if let Ok(data) = field.bytes().await {
            if std::fs::write(&path, data).is_ok() {
                saved = Some(path);
            }
        }
    }
    let target = saved
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    if target.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    prune_jobs_async(&state).await;
    let id = uuid_simple();
    let job = Job::new(id.clone(), target.clone());
    {
        let mut jobs = state.jobs.lock().await;
        jobs.insert(id.clone(), job);
    }
    let args = vec!["scan".to_string(), target.clone()];
    let state_clone = state.clone();
    let id_clone = id.clone();
    tokio::spawn(async move {
        run_job(state_clone, id_clone, target, args).await;
    });
    Ok(Json(serde_json::json!({ "job_id": id })))
}

async fn list_jobs(State(state): State<AppState>) -> Json<serde_json::Value> {
    let jobs = state.jobs.lock().await;
    let list: Vec<_> = jobs
        .values()
        .map(|j| {
            serde_json::json!({
                "id": j.id,
                "target": j.target,
                "status": j.status,
                "started_at": j.started_at,
                "finished_at": j.finished_at,
                "exit_code": j.exit_code,
                "verdict": j.report.as_ref().and_then(|r| r.get("verdict")).cloned(),
            })
        })
        .collect();
    Json(serde_json::json!({ "jobs": list }))
}

async fn get_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let jobs = state.jobs.lock().await;
    match jobs.get(&id) {
        Some(j) => Ok(Json(serde_json::to_value(j).unwrap_or_default())),
        None => Err(StatusCode::NOT_FOUND),
    }
}

async fn cancel_job(State(state): State<AppState>, Path(id): Path<String>) -> StatusCode {
    let pid = {
        let mut jobs = state.jobs.lock().await;
        if let Some(j) = jobs.get_mut(&id) {
            j.status = JobStatus::Cancelled;
            j.pid
        } else {
            return StatusCode::NOT_FOUND;
        }
    };
    if let Some(pid) = pid {
        kill_pid(pid);
    }
    StatusCode::NO_CONTENT
}

fn kill_pid(pid: u32) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
}

async fn shutdown() -> StatusCode {
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        std::process::exit(0);
    });
    StatusCode::NO_CONTENT
}

async fn prune_jobs_async(state: &AppState) {
    const MAX_JOBS: usize = 100;
    let mut jobs = state.jobs.lock().await;
    if jobs.len() < MAX_JOBS {
        return;
    }
    // Collect completed/failed/cancelled jobs sorted by started_at.
    let mut candidates: Vec<(String, String)> = jobs
        .iter()
        .filter(|(_, j)| {
            matches!(
                j.status,
                JobStatus::Completed | JobStatus::Failed | JobStatus::Cancelled
            )
        })
        .map(|(id, j)| (id.clone(), j.started_at.clone()))
        .collect();
    candidates.sort_by(|a, b| a.1.cmp(&b.1));
    let to_remove = jobs.len().saturating_sub(MAX_JOBS - 1);
    for (id, _) in candidates.into_iter().take(to_remove) {
        if let Some(j) = jobs.remove(&id) {
            if let Some(p) = j.out_path {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

fn uuid_simple() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{:x}", t)
}
