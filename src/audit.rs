use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub tool_name: String,
    pub parameters: serde_json::Value,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub success: bool,
    pub error_message: Option<String>,
    pub execution_time_ms: u64,
}

pub struct ToolExecutionRequest {
    pub tool_name: String,
    pub parameters: serde_json::Value,
    pub user_id: Option<String>,
    pub ip_address: Option<String>,
    pub success: bool,
    pub error_message: Option<String>,
    pub execution_time_ms: u64,
}

pub struct AuditLogger {
    log_file: PathBuf,
    entries: Arc<RwLock<Vec<AuditEntry>>>,
}

impl AuditLogger {
    #[must_use]
    pub fn new(log_file: PathBuf) -> Self {
        Self {
            log_file,
            entries: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub async fn log_tool_execution(&self, request: ToolExecutionRequest) {
        let entry = AuditEntry {
            timestamp: Utc::now(),
            tool_name: request.tool_name,
            parameters: request.parameters,
            user_id: request.user_id,
            ip_address: request.ip_address,
            success: request.success,
            error_message: request.error_message,
            execution_time_ms: request.execution_time_ms,
        };

        // Add to in-memory list
        {
            let mut entries = self.entries.write().await;
            entries.push(entry.clone());
        }

        // Write to file
        if let Err(e) = self.write_entry_to_file(&entry) {
            error!("Failed to write audit entry to file: {}", e);
        }
    }

    fn write_entry_to_file(&self, entry: &AuditEntry) -> std::io::Result<()> {
        let log_line = serde_json::to_string(entry)?;

        // Ensure directory exists
        if let Some(parent) = self.log_file.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_file)?;

        writeln!(file, "{log_line}")?;
        file.flush()?;

        Ok(())
    }

    pub async fn get_recent_entries(&self, limit: usize) -> Vec<AuditEntry> {
        let entries = self.entries.read().await;
        entries.iter().rev().take(limit).cloned().collect()
    }

    pub async fn get_entries_by_tool(&self, tool_name: &str) -> Vec<AuditEntry> {
        let entries = self.entries.read().await;
        entries
            .iter()
            .filter(|entry| entry.tool_name == tool_name)
            .cloned()
            .collect()
    }
}

impl Clone for AuditLogger {
    fn clone(&self) -> Self {
        Self {
            log_file: self.log_file.clone(),
            entries: self.entries.clone(),
        }
    }
}
