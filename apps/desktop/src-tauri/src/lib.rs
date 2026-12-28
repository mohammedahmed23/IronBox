pub mod commands;
pub mod state;

use tauri::Manager;
use tracing_subscriber::EnvFilter;

use crate::state::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let app_state = match AppState::initialize() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Fatal IronBox startup error: {e}");
            std::process::exit(1);
        }
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            commands::list_guest_profiles,
            commands::open_official_os_download,
            commands::list_vms,
            commands::get_vm,
            commands::validate_vm,
            commands::create_vm,
            commands::update_vm,
            commands::rename_vm,
            commands::clone_vm,
            commands::inspect_import_source,
            commands::import_vm,
            commands::export_vm_ova,
            commands::delete_vm,
            commands::start_vm,
            commands::pause_vm,
            commands::resume_vm,
            commands::graceful_shutdown_vm,
            commands::force_stop_vm,
            commands::restart_vm,
            commands::attach_iso,
            commands::eject_iso,
            commands::inspect_vm_disk,
            commands::resize_vm_disk,
            commands::check_vm_disk,
            commands::add_vm_disk,
            commands::remove_vm_disk,
            commands::read_serial_console,
            commands::send_serial_input,
            commands::list_host_usb_devices,
            commands::get_usb_guidance,
            commands::list_attached_usb,
            commands::attach_usb_live,
            commands::detach_usb_live,
            commands::refresh_guest_telemetry,
            commands::transfer_file_to_vm,
            commands::open_virtio_win_download,
            commands::get_display_session,
            commands::get_share_session,
            commands::update_vm_display_prefs,
            commands::apply_guest_resolution,
            commands::get_display_architecture,
            commands::list_display_backends,
            commands::check_windows11_readiness,
            commands::convert_vm_nvram_to_qcow2,
            commands::enable_localhost_rdp,
            commands::launch_windows_rdp,
            commands::launch_external_spice_viewer,
            commands::send_vm_key_combo,
            commands::capture_vm_screenshot,
            commands::get_snapshot_capabilities,
            commands::list_snapshots,
            commands::create_snapshot,
            commands::restore_snapshot,
            commands::delete_snapshot,
            commands::list_networks,
            commands::create_network,
            commands::delete_network,
            commands::list_host_adapters,
            commands::get_bridged_guidance,
            commands::get_switch_metrics,
            commands::start_network_pcap,
            commands::stop_network_pcap,
            commands::list_labs,
            commands::create_lab,
            commands::update_lab,
            commands::delete_lab,
            commands::start_lab,
            commands::stop_lab,
            commands::snapshot_lab,
            commands::restore_lab_snapshot,
            commands::get_host_diagnostics,
            commands::get_vm_logs,
            commands::get_audit_log,
            commands::verify_audit_chain,
            commands::get_preferences,
            commands::save_preferences,
        ])
        .build(tauri::generate_context!())
        .unwrap_or_else(|e| {
            eprintln!("Error building Tauri desktop application: {e}");
            std::process::exit(1);
        });

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            let state = app_handle.state::<AppState>();
            tauri::async_runtime::block_on(async {
                state.runtime.shutdown_all().await;
                state.switches.shutdown_all().await;
            });
        }
    });
}
