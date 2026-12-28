//! Virtual networking for IronBox:
//! - Safe zero-privilege NAT (QEMU SLIRP) with loopback-restricted port forwarding
//! - Air-gapped Isolated Lab Networks backed by an embedded pure-Rust Layer-2 Ethernet switch
//! - Optional Bridged Networking via Windows TAP-Windows adapters with explicit privilege guidance

pub mod dhcp;
pub mod error;
pub mod host_adapters;
pub mod pcap;
pub mod qemu_net;
pub mod share_server;
pub mod switch;

pub use dhcp::{DhcpLeaseRecord, EmbeddedLabDhcpServer};
pub use error::NetworkError;
pub use host_adapters::{
    bridged_networking_guidance, discover_host_tap_adapters, BridgedGuidance, HostNetworkAdapter,
};
pub use pcap::{PcapCaptureStatus, PcapCaptureWriter};
pub use qemu_net::{build_qemu_nic_args, ResolvedNicEndpoints};
pub use share_server::{ShareSessionTicket, SharedFolderServerManager};
pub use switch::{IsolatedSwitchManager, SwitchMetrics};
