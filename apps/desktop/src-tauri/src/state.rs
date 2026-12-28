use std::path::PathBuf;
use std::sync::Arc;

use qemu_backend::{discover_qemu_installation, VmRuntimeManager};
use vm_core::{AppPreferences, MetadataStore};
use vm_display::DisplayProxyManager;
use vm_network::IsolatedSwitchManager;
use vm_security::AuditLogger;

pub struct AppState {
    pub data_dir: PathBuf,
    pub store: MetadataStore,
    pub audit: AuditLogger,
    pub switches: Arc<IsolatedSwitchManager>,
    pub display_proxies: Arc<DisplayProxyManager>,
    pub runtime: VmRuntimeManager,
}

impl AppState {
    pub fn initialize() -> Result<Self, String> {
        let data_dir = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("IronBox");
        std::fs::create_dir_all(&data_dir)
            .map_err(|e| format!("Failed to create IronBox app data dir: {e}"))?;

        let db_path = data_dir.join("metadata.sqlite");
        let audit_path = data_dir.join("audit.jsonl");

        let store = MetadataStore::open(&db_path)
            .map_err(|e| format!("Failed to initialize SQLite metadata store: {e}"))?;
        let audit = AuditLogger::open(&audit_path)
            .map_err(|e| format!("Failed to initialize audit logger: {e}"))?;

        // Ensure default VM storage directory exists
        let prefs = store.get_preferences().unwrap_or_default();
        let _ = std::fs::create_dir_all(&prefs.vm_storage_dir);

        let switches = Arc::new(IsolatedSwitchManager::new());
        let display_proxies = Arc::new(DisplayProxyManager::new());
        let runtime = VmRuntimeManager::new(Arc::clone(&switches), Arc::clone(&display_proxies));

        Ok(Self {
            data_dir,
            store,
            audit,
            switches,
            display_proxies,
            runtime,
        })
    }

    pub fn preferences(&self) -> Result<AppPreferences, String> {
        self.store
            .get_preferences()
            .map_err(|e| format!("Failed to load preferences: {e}"))
    }

    pub fn resolve_qemu_img(&self, prefs: &AppPreferences) -> Result<PathBuf, String> {
        let discovery = discover_qemu_installation(prefs);
        discovery.qemu_img.ok_or_else(|| {
            "qemu-img was not found. Install QEMU (see BUILDING.md) or configure its path in Preferences."
                .to_string()
        })
    }
}
