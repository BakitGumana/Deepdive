use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct AppState {
    pub jobs: Arc<Mutex<HashMap<String, crate::web::jobs::Job>>>,
    pub binary: PathBuf,
    pub token: Option<String>,
}

impl AppState {
    pub fn new(token: Option<String>) -> Self {
        Self {
            jobs: Arc::new(Mutex::new(HashMap::new())),
            binary: std::env::current_exe().unwrap_or_else(|_| PathBuf::from("deepdive")),
            token,
        }
    }
}
