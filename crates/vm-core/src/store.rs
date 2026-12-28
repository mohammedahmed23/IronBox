use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::CoreError;
use crate::model::{
    AppPreferences, LabGroup, NetworkMode, SnapshotRecord, VirtualNetwork, VmConfig,
};

/// SQLite-backed persistent metadata store for VMs, virtual networks, snapshots, and preferences.
pub struct MetadataStore {
    conn: Mutex<Connection>,
}

impl MetadataStore {
    pub fn open(db_path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        store.seed_default_networks()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.migrate()?;
        store.seed_default_networks()?;
        Ok(store)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CoreError> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Database("SQLite connection mutex poisoned".into()))
    }

    fn migrate(&self) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS vms (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL UNIQUE,
                config_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                id TEXT PRIMARY KEY NOT NULL,
                vm_id TEXT NOT NULL,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_live INTEGER NOT NULL DEFAULT 0,
                vm_state_bytes INTEGER NOT NULL DEFAULT 0,
                parent_name TEXT,
                UNIQUE(vm_id, name),
                FOREIGN KEY(vm_id) REFERENCES vms(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS labs (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL,
                network_id TEXT,
                vm_ids_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS virtual_networks (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL UNIQUE,
                mode TEXT NOT NULL,
                cidr TEXT NOT NULL,
                dhcp_enabled INTEGER NOT NULL DEFAULT 1,
                bridge_interface TEXT,
                description TEXT NOT NULL,
                is_builtin INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_preferences (
                singleton_key INTEGER PRIMARY KEY CHECK (singleton_key = 1),
                prefs_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            "#,
        )?;
        // Backwards-compatible migration for existing databases created prior to v0.2
        let _ = conn.execute("ALTER TABLE snapshots ADD COLUMN parent_name TEXT", []);
        Ok(())
    }

    fn seed_default_networks(&self) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            r#"
            INSERT OR IGNORE INTO virtual_networks
                (id, name, mode, cidr, dhcp_enabled, bridge_interface, description, is_builtin, created_at)
            VALUES
                ('net-default-nat', 'Default NAT (SLIRP)', 'nat', '10.0.2.0/24', 1, NULL,
                 'Safe default user-mode NAT network with outbound internet access and no inbound LAN exposure.', 1, ?1),
                ('net-cyber-lab', 'Cyber Lab Isolated (Air-Gapped)', 'isolated', '10.66.0.0/24', 1, NULL,
                 'Air-gapped Layer-2 virtual switch with built-in DHCPv4 for multi-VM cybersecurity labs. Zero packets leave localhost.', 1, ?1)
            "#,
            params![now],
        )?;
        Ok(())
    }

    // ---- VM CRUD ----

    pub fn insert_vm(&self, vm: &VmConfig) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let json = serde_json::to_string(vm)?;
        conn.execute(
            "INSERT INTO vms (id, name, config_json, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                vm.id,
                vm.name,
                json,
                vm.created_at.to_rfc3339(),
                vm.updated_at.to_rfc3339()
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                CoreError::Conflict(format!("A VM named '{}' already exists.", vm.name))
            }
            other => CoreError::from(other),
        })?;
        Ok(())
    }

    pub fn update_vm(&self, vm: &VmConfig) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let json = serde_json::to_string(vm)?;
        let rows = conn
            .execute(
                "UPDATE vms SET name = ?2, config_json = ?3, updated_at = ?4 WHERE id = ?1",
                params![vm.id, vm.name, json, vm.updated_at.to_rfc3339()],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
                {
                    CoreError::Conflict(format!("A VM named '{}' already exists.", vm.name))
                }
                other => CoreError::from(other),
            })?;
        if rows == 0 {
            return Err(CoreError::NotFound(format!("VM '{}' not found", vm.id)));
        }
        Ok(())
    }

    pub fn get_vm(&self, vm_id: &str) -> Result<VmConfig, CoreError> {
        let conn = self.lock_conn()?;
        let json: Option<String> = conn
            .query_row(
                "SELECT config_json FROM vms WHERE id = ?1",
                params![vm_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(raw) = json else {
            return Err(CoreError::NotFound(format!("VM '{vm_id}' not found")));
        };
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn list_vms(&self) -> Result<Vec<VmConfig>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt =
            conn.prepare("SELECT config_json FROM vms ORDER BY updated_at DESC, name ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut vms = Vec::new();
        for row in rows {
            let raw = row?;
            vms.push(serde_json::from_str(&raw)?);
        }
        Ok(vms)
    }

    pub fn delete_vm(&self, vm_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let rows = conn.execute("DELETE FROM vms WHERE id = ?1", params![vm_id])?;
        if rows == 0 {
            return Err(CoreError::NotFound(format!("VM '{vm_id}' not found")));
        }

        // Prune deleted VM ID from any Cyber Lab groups so labs never keep stale phantom IDs
        let mut updates: Vec<(String, String)> = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT id, vm_ids_json FROM labs")?;
            let lab_rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in lab_rows {
                let (lab_id, raw_ids) = row?;
                if let Ok(mut ids) = serde_json::from_str::<Vec<String>>(&raw_ids) {
                    let before = ids.len();
                    ids.retain(|id| id != vm_id);
                    if ids.len() != before {
                        updates.push((lab_id, serde_json::to_string(&ids)?));
                    }
                }
            }
        }
        for (lab_id, new_json) in updates {
            let _ = conn.execute(
                "UPDATE labs SET vm_ids_json = ?2 WHERE id = ?1",
                params![lab_id, new_json],
            );
        }
        Ok(())
    }

    // ---- Snapshots ----

    pub fn insert_snapshot(&self, snap: &SnapshotRecord) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            r#"
            INSERT INTO snapshots (id, vm_id, name, description, created_at, is_live, vm_state_bytes, parent_name)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                snap.id,
                snap.vm_id,
                snap.name,
                snap.description,
                snap.created_at.to_rfc3339(),
                i32::from(snap.is_live),
                snap.vm_state_bytes as i64,
                snap.parent_name
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                CoreError::Conflict(format!(
                    "Snapshot '{}' already exists for this VM.",
                    snap.name
                ))
            }
            other => CoreError::from(other),
        })?;
        Ok(())
    }

    pub fn list_snapshots(&self, vm_id: &str) -> Result<Vec<SnapshotRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, vm_id, name, description, created_at, is_live, vm_state_bytes, parent_name
             FROM snapshots WHERE vm_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![vm_id], |row| {
            let created_raw: String = row.get(4)?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let is_live_int: i32 = row.get(5)?;
            let bytes: i64 = row.get(6)?;
            Ok(SnapshotRecord {
                id: row.get(0)?,
                vm_id: row.get(1)?,
                name: row.get(2)?,
                description: row.get(3)?,
                created_at,
                is_live: is_live_int != 0,
                vm_state_bytes: u64::try_from(bytes).unwrap_or(0),
                parent_name: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_snapshot(&self, vm_id: &str, name: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let deleted_parent: Option<Option<String>> = conn
            .query_row(
                "SELECT parent_name FROM snapshots WHERE vm_id = ?1 AND name = ?2",
                params![vm_id, name],
                |row| row.get(0),
            )
            .optional()?;
        let Some(grandparent) = deleted_parent else {
            return Err(CoreError::NotFound(format!(
                "Snapshot '{name}' not found for VM '{vm_id}'"
            )));
        };

        // Re-parent any child snapshots so the snapshot tree remains unbroken
        conn.execute(
            "UPDATE snapshots SET parent_name = ?1 WHERE vm_id = ?2 AND parent_name = ?3",
            params![grandparent, vm_id, name],
        )?;
        conn.execute(
            "DELETE FROM snapshots WHERE vm_id = ?1 AND name = ?2",
            params![vm_id, name],
        )?;
        Ok(())
    }

    // ---- Virtual Networks ----

    pub fn list_networks(&self) -> Result<Vec<VirtualNetwork>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, mode, cidr, dhcp_enabled, bridge_interface, description, is_builtin, created_at
             FROM virtual_networks ORDER BY is_builtin DESC, name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let mode_str: String = row.get(2)?;
            let mode = match mode_str.as_str() {
                "nat" => NetworkMode::Nat,
                "isolated" => NetworkMode::Isolated,
                "bridged" => NetworkMode::Bridged,
                _ => NetworkMode::Disconnected,
            };
            let created_raw: String = row.get(8)?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(VirtualNetwork {
                id: row.get(0)?,
                name: row.get(1)?,
                mode,
                cidr: row.get(3)?,
                dhcp_enabled: row.get::<_, i32>(4)? != 0,
                bridge_interface: row.get(5)?,
                description: row.get(6)?,
                is_builtin: row.get::<_, i32>(7)? != 0,
                created_at,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn insert_network(&self, net: &VirtualNetwork) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let mode = match net.mode {
            NetworkMode::Nat => "nat",
            NetworkMode::Isolated => "isolated",
            NetworkMode::Bridged => "bridged",
            NetworkMode::Disconnected => "disconnected",
        };
        conn.execute(
            r#"
            INSERT INTO virtual_networks
                (id, name, mode, cidr, dhcp_enabled, bridge_interface, description, is_builtin, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
            params![
                net.id,
                net.name,
                mode,
                net.cidr,
                i32::from(net.dhcp_enabled),
                net.bridge_interface,
                net.description,
                i32::from(net.is_builtin),
                net.created_at.to_rfc3339()
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                CoreError::Conflict(format!("A virtual network named '{}' already exists.", net.name))
            }
            other => CoreError::from(other),
        })?;
        Ok(())
    }

    pub fn delete_network(&self, network_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let builtin: Option<i32> = conn
            .query_row(
                "SELECT is_builtin FROM virtual_networks WHERE id = ?1",
                params![network_id],
                |row| row.get(0),
            )
            .optional()?;
        match builtin {
            None => Err(CoreError::NotFound(format!(
                "Virtual network '{network_id}' not found"
            ))),
            Some(1) => Err(CoreError::Validation(
                "Built-in networks cannot be deleted.".into(),
            )),
            Some(_) => {
                conn.execute(
                    "DELETE FROM virtual_networks WHERE id = ?1",
                    params![network_id],
                )?;
                Ok(())
            }
        }
    }

    // ---- Cyber Labs ----

    pub fn list_labs(&self) -> Result<Vec<LabGroup>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, description, network_id, vm_ids_json, created_at
             FROM labs ORDER BY created_at DESC, name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let vm_ids_raw: String = row.get(4)?;
            let vm_ids: Vec<String> = serde_json::from_str(&vm_ids_raw).unwrap_or_default();
            let created_raw: String = row.get(5)?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(LabGroup {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                network_id: row.get(3)?,
                vm_ids,
                created_at,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_lab(&self, lab_id: &str) -> Result<LabGroup, CoreError> {
        let labs = self.list_labs()?;
        labs.into_iter()
            .find(|l| l.id == lab_id)
            .ok_or_else(|| CoreError::NotFound(format!("Lab '{lab_id}' not found")))
    }

    pub fn insert_lab(&self, lab: &LabGroup) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let vm_ids_json = serde_json::to_string(&lab.vm_ids)?;
        conn.execute(
            "INSERT INTO labs (id, name, description, network_id, vm_ids_json, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                lab.id,
                lab.name,
                lab.description,
                lab.network_id,
                vm_ids_json,
                lab.created_at.to_rfc3339()
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                CoreError::Conflict(format!("A lab named '{}' already exists.", lab.name))
            }
            other => CoreError::from(other),
        })?;
        Ok(())
    }

    pub fn update_lab(&self, lab: &LabGroup) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let vm_ids_json = serde_json::to_string(&lab.vm_ids)?;
        let rows = conn.execute(
            "UPDATE labs SET name = ?2, description = ?3, network_id = ?4, vm_ids_json = ?5 WHERE id = ?1",
            params![lab.id, lab.name, lab.description, lab.network_id, vm_ids_json],
        )?;
        if rows == 0 {
            return Err(CoreError::NotFound(format!("Lab '{}' not found", lab.id)));
        }
        Ok(())
    }

    pub fn delete_lab(&self, lab_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let rows = conn.execute("DELETE FROM labs WHERE id = ?1", params![lab_id])?;
        if rows == 0 {
            return Err(CoreError::NotFound(format!("Lab '{lab_id}' not found")));
        }
        Ok(())
    }

    // ---- Preferences ----

    pub fn get_preferences(&self) -> Result<AppPreferences, CoreError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT prefs_json FROM app_preferences WHERE singleton_key = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(AppPreferences::default()),
        }
    }

    pub fn save_preferences(&self, prefs: &AppPreferences) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        let json = serde_json::to_string(prefs)?;
        conn.execute(
            r#"
            INSERT INTO app_preferences (singleton_key, prefs_json, updated_at)
            VALUES (1, ?1, ?2)
            ON CONFLICT(singleton_key) DO UPDATE SET
                prefs_json = excluded.prefs_json,
                updated_at = excluded.updated_at
            "#,
            params![json, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::model::OsGuestProfileId;
    use crate::profiles::{build_vm_from_profile, CreateVmRequest};
    use tempfile::tempdir;

    #[test]
    fn sqlite_vm_snapshot_network_and_prefs_roundtrip() {
        let store = MetadataStore::open_in_memory().unwrap();
        let dir = tempdir().unwrap();

        // Seeded default networks exist
        let nets = store.list_networks().unwrap();
        assert_eq!(nets.len(), 2);

        let mut vm = build_vm_from_profile(
            CreateVmRequest {
                name: "Ubuntu Dev".into(),
                description: Some("Dev workstation".into()),
                os_profile: OsGuestProfileId::Ubuntu,
                vcpus: Some(4),
                ram_mb: Some(4096),
                disk_size_gb: Some(40),
                firmware: None,
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        store.insert_vm(&vm).unwrap();
        let fetched = store.get_vm(&vm.id).unwrap();
        assert_eq!(fetched.name, "Ubuntu Dev");

        vm.name = "Ubuntu Workstation".into();
        store.update_vm(&vm).unwrap();
        assert_eq!(store.get_vm(&vm.id).unwrap().name, "Ubuntu Workstation");

        let snap = SnapshotRecord {
            id: uuid::Uuid::new_v4().to_string(),
            vm_id: vm.id.clone(),
            name: "clean-install".into(),
            description: "Fresh Ubuntu install".into(),
            created_at: Utc::now(),
            is_live: false,
            vm_state_bytes: 0,
            parent_name: None,
        };
        store.insert_snapshot(&snap).unwrap();
        assert_eq!(store.list_snapshots(&vm.id).unwrap().len(), 1);

        let mut prefs = store.get_preferences().unwrap();
        prefs.input_release_shortcut = "RightCtrl".into();
        store.save_preferences(&prefs).unwrap();
        assert_eq!(
            store.get_preferences().unwrap().input_release_shortcut,
            "RightCtrl"
        );

        store.delete_vm(&vm.id).unwrap();
        assert!(store.list_snapshots(&vm.id).unwrap().is_empty());
    }

    #[test]
    fn delete_vm_prunes_labs_and_delete_snapshot_reparents_children() {
        let store = MetadataStore::open_in_memory().unwrap();
        let dir = tempdir().unwrap();

        let vm = build_vm_from_profile(
            CreateVmRequest {
                name: "Kali Target".into(),
                description: None,
                os_profile: OsGuestProfileId::KaliLinux,
                vcpus: Some(2),
                ram_mb: Some(2048),
                disk_size_gb: Some(30),
                firmware: None,
                enable_tpm: None,
                iso_path: None,
                network_mode: None,
                network_id: None,
                acceleration: None,
            },
            dir.path(),
        );
        store.insert_vm(&vm).unwrap();

        // Build 3-level snapshot chain: base -> mid -> leaf
        for (name, parent) in [
            ("base", None),
            ("mid", Some("base".to_string())),
            ("leaf", Some("mid".to_string())),
        ] {
            store
                .insert_snapshot(&SnapshotRecord {
                    id: uuid::Uuid::new_v4().to_string(),
                    vm_id: vm.id.clone(),
                    name: name.into(),
                    description: String::new(),
                    created_at: Utc::now(),
                    is_live: false,
                    vm_state_bytes: 0,
                    parent_name: parent,
                })
                .unwrap();
        }
        // Deleting 'mid' must reparent 'leaf' -> 'base'
        store.delete_snapshot(&vm.id, "mid").unwrap();
        let remaining = store.list_snapshots(&vm.id).unwrap();
        let leaf = remaining.iter().find(|s| s.name == "leaf").unwrap();
        assert_eq!(leaf.parent_name.as_deref(), Some("base"));

        // Attach VM to a Cyber Lab, then delete VM -> lab must prune phantom vm_id
        let lab = LabGroup {
            id: "lab-01".into(),
            name: "Red Team Range".into(),
            description: String::new(),
            network_id: Some("net-cyber-lab".into()),
            vm_ids: vec![vm.id.clone(), "other-vm".into()],
            created_at: Utc::now(),
        };
        store.insert_lab(&lab).unwrap();
        store.delete_vm(&vm.id).unwrap();

        let updated_lab = store.get_lab("lab-01").unwrap();
        assert_eq!(updated_lab.vm_ids, vec!["other-vm".to_string()]);
    }
}
