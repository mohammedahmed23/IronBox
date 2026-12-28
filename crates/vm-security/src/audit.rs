use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::SecurityError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    VmCreated,
    VmUpdated,
    VmRenamed,
    VmCloned,
    VmDeleted,
    VmStarted,
    VmStopped,
    VmRestarted,
    MediaChanged,
    SnapshotCreated,
    SnapshotRestored,
    SnapshotDeleted,
    NetworkChanged,
    DisplaySessionStarted,
    DisplaySessionEnded,
    PreferencesUpdated,
    SecurityViolation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Denied,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: AuditEventType,
    pub outcome: AuditOutcome,
    pub vm_id: Option<String>,
    pub summary: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Append-only JSONL audit log with SHA-256 hash chaining for tamper detection.
pub struct AuditLogger {
    path: PathBuf,
    last_hash: Mutex<String>,
}

impl AuditLogger {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, SecurityError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| SecurityError::AuditLog(format!("create audit dir failed: {e}")))?;
        }
        let initial_hash = Self::read_tail_hash(&path)?;
        Ok(Self {
            path,
            last_hash: Mutex::new(initial_hash),
        })
    }

    fn read_tail_hash(path: &Path) -> Result<String, SecurityError> {
        if !path.exists() {
            return Ok("0".repeat(64));
        }
        let file = File::open(path)
            .map_err(|e| SecurityError::AuditLog(format!("open audit log failed: {e}")))?;
        let reader = BufReader::new(file);
        let mut last = "0".repeat(64);
        for line in reader.lines() {
            let line =
                line.map_err(|e| SecurityError::AuditLog(format!("read audit line failed: {e}")))?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                last = entry.entry_hash;
            }
        }
        Ok(last)
    }

    pub fn record(
        &self,
        event_type: AuditEventType,
        outcome: AuditOutcome,
        vm_id: Option<String>,
        summary: impl Into<String>,
    ) -> Result<AuditEntry, SecurityError> {
        let mut guard = self
            .last_hash
            .lock()
            .map_err(|_| SecurityError::AuditLog("audit mutex poisoned".into()))?;

        let id = uuid::Uuid::new_v4().to_string();
        let timestamp = Utc::now();
        let summary = summary.into();
        let prev_hash = guard.clone();

        let entry_hash = compute_entry_hash(
            &id,
            &timestamp,
            &event_type,
            &outcome,
            vm_id.as_deref(),
            &summary,
            &prev_hash,
        );

        let entry = AuditEntry {
            id,
            timestamp,
            event_type,
            outcome,
            vm_id,
            summary,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| SecurityError::AuditLog(format!("append audit log failed: {e}")))?;

        let line = serde_json::to_string(&entry)
            .map_err(|e| SecurityError::AuditLog(format!("serialize audit entry failed: {e}")))?;
        writeln!(file, "{line}")
            .map_err(|e| SecurityError::AuditLog(format!("write audit line failed: {e}")))?;
        file.flush()
            .map_err(|e| SecurityError::AuditLog(format!("flush audit log failed: {e}")))?;

        *guard = entry_hash;
        Ok(entry)
    }

    /// Reads the most recent `limit` audit entries (newest first).
    pub fn read_recent(&self, limit: usize) -> Result<Vec<AuditEntry>, SecurityError> {
        let _guard = self
            .last_hash
            .lock()
            .map_err(|_| SecurityError::AuditLog("audit mutex poisoned".into()))?;
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path)
            .map_err(|e| SecurityError::AuditLog(format!("open audit log failed: {e}")))?;
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line in reader.lines() {
            let line =
                line.map_err(|e| SecurityError::AuditLog(format!("read audit line failed: {e}")))?;
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) {
                entries.push(entry);
            }
        }
        entries.reverse();
        entries.truncate(limit);
        Ok(entries)
    }

    /// Verifies the SHA-256 hash chain across all persisted audit entries.
    pub fn verify_chain(&self) -> Result<bool, SecurityError> {
        let _guard = self
            .last_hash
            .lock()
            .map_err(|_| SecurityError::AuditLog("audit mutex poisoned".into()))?;
        if !self.path.exists() {
            return Ok(true);
        }
        let file = File::open(&self.path)
            .map_err(|e| SecurityError::AuditLog(format!("open audit log failed: {e}")))?;
        let reader = BufReader::new(file);
        let mut expected_prev = "0".repeat(64);
        for line in reader.lines() {
            let line =
                line.map_err(|e| SecurityError::AuditLog(format!("read audit line failed: {e}")))?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)
                .map_err(|e| SecurityError::AuditLog(format!("corrupted audit entry JSON: {e}")))?;
            if entry.prev_hash != expected_prev {
                return Ok(false);
            }
            let recomputed = compute_entry_hash(
                &entry.id,
                &entry.timestamp,
                &entry.event_type,
                &entry.outcome,
                entry.vm_id.as_deref(),
                &entry.summary,
                &entry.prev_hash,
            );
            if recomputed != entry.entry_hash {
                return Ok(false);
            }
            expected_prev = entry.entry_hash;
        }
        Ok(true)
    }
}

fn compute_entry_hash(
    id: &str,
    timestamp: &DateTime<Utc>,
    event_type: &AuditEventType,
    outcome: &AuditOutcome,
    vm_id: Option<&str>,
    summary: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(id.as_bytes());
    hasher.update(b"|");
    hasher.update(timestamp.to_rfc3339().as_bytes());
    hasher.update(b"|");
    hasher.update(format!("{event_type:?}|{outcome:?}").as_bytes());
    hasher.update(b"|");
    hasher.update(vm_id.unwrap_or("").as_bytes());
    hasher.update(b"|");
    hasher.update(summary.as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn hash_chain_verifies_and_detects_tampering() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.jsonl");
        let logger = AuditLogger::open(&log_path).unwrap();

        logger
            .record(
                AuditEventType::VmCreated,
                AuditOutcome::Success,
                Some("vm-1".into()),
                "Created Kali VM",
            )
            .unwrap();
        logger
            .record(
                AuditEventType::VmStarted,
                AuditOutcome::Success,
                Some("vm-1".into()),
                "Started Kali VM with WHPX",
            )
            .unwrap();

        assert!(logger.verify_chain().unwrap());
        assert_eq!(logger.read_recent(10).unwrap().len(), 2);

        // Tamper with first entry text
        let content = std::fs::read_to_string(&log_path).unwrap();
        let tampered = content.replacen("Created Kali VM", "Created Tampered VM", 1);
        std::fs::write(&log_path, tampered).unwrap();
        assert!(!logger.verify_chain().unwrap());
    }
}
