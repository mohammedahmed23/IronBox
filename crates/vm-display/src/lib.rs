//! Display protocol integration, QEMU graphics/vdagent configuration, authenticated
//! loopback WebSocket-to-RFB proxy, and extension traits for future 3D/SPICE backends.

pub mod error;
pub mod profile;
pub mod ws_proxy;

pub use error::DisplayError;
pub use profile::{
    build_qemu_display_args, display_architecture_summary, list_display_backends,
    DisplayArchitectureEvaluation, DisplayBackendDescriptor, DisplayBackendExtension,
    DisplayOptionEvaluation, EmbeddedRfbWsBackend, ExternalSpiceBackend, LinuxKvmVirglBackend,
};
pub use ws_proxy::{DisplayProxyManager, DisplaySessionTicket};
