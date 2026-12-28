use std::collections::HashMap;

use vm_core::{NetworkAdapterConfig, NetworkMode, NicModel};
use vm_security::{escape_qemu_opt_value, validate_mac_address, validate_port_forward};

use crate::error::NetworkError;

/// Resolved local loopback ports for isolated L2 virtual switches attached to a VM's NICs.
#[derive(Debug, Default)]
pub struct ResolvedNicEndpoints {
    /// Maps `network_id` -> local loopback TCP port of the running `IsolatedSwitchManager` switch.
    pub isolated_switch_ports: HashMap<String, u16>,
}

/// Builds shell-free QEMU `-netdev` and `-device` CLI arguments for all NICs configured on a VM.
pub fn build_qemu_nic_args(
    nics: &[NetworkAdapterConfig],
    endpoints: &ResolvedNicEndpoints,
) -> Result<Vec<String>, NetworkError> {
    let mut args = Vec::new();

    if nics.is_empty() {
        args.push("-nic".into());
        args.push("none".into());
        return Ok(args);
    }

    for (idx, nic) in nics.iter().enumerate() {
        let mac = validate_mac_address(&nic.mac_address)?;
        let netdev_id = format!("net{idx}");
        let device_driver = match nic.nic_model {
            NicModel::VirtioNet => "virtio-net-pci",
            NicModel::E1000e => "e1000e",
            NicModel::Rtl8139 => "rtl8139",
        };

        let effective_mode = if nic.link_up {
            nic.mode
        } else {
            NetworkMode::Disconnected
        };

        match effective_mode {
            NetworkMode::Nat => {
                let mut netdev = format!("user,id={netdev_id}");
                for fwd in &nic.port_forwards {
                    validate_port_forward(
                        &fwd.protocol,
                        fwd.host_ip,
                        fwd.host_port,
                        fwd.guest_port,
                    )?;
                    let host_addr = if fwd.host_ip.is_ipv6() {
                        format!("[{}]", fwd.host_ip)
                    } else {
                        fwd.host_ip.to_string()
                    };
                    netdev.push_str(&format!(
                        ",hostfwd={}:{}:{}-:{}",
                        fwd.protocol, host_addr, fwd.host_port, fwd.guest_port
                    ));
                }
                args.push("-netdev".into());
                args.push(netdev);
                args.push("-device".into());
                args.push(format!("{device_driver},netdev={netdev_id},mac={mac}"));
            }
            NetworkMode::Isolated => {
                let net_id = nic.network_id.as_deref().unwrap_or("net-cyber-lab");
                let port = endpoints.isolated_switch_ports.get(net_id).ok_or_else(|| {
                    NetworkError::Switch(format!(
                        "No isolated L2 switch port resolved for network '{net_id}'"
                    ))
                })?;
                args.push("-netdev".into());
                args.push(format!("socket,id={netdev_id},connect=127.0.0.1:{port}"));
                args.push("-device".into());
                args.push(format!("{device_driver},netdev={netdev_id},mac={mac}"));
            }
            NetworkMode::Bridged => {
                let iface = nic.bridge_interface.as_deref().ok_or_else(|| {
                    NetworkError::InvalidConfig(format!(
                        "Bridged NIC '{}' is missing a TAP-Windows interface name",
                        nic.id
                    ))
                })?;
                let escaped_iface = escape_qemu_opt_value(iface)?;
                args.push("-netdev".into());
                #[cfg(windows)]
                {
                    args.push(format!("tap,id={netdev_id},ifname={escaped_iface}"));
                }
                #[cfg(not(windows))]
                {
                    args.push(format!(
                        "tap,id={netdev_id},ifname={escaped_iface},script=no,downscript=no"
                    ));
                }
                args.push("-device".into());
                args.push(format!("{device_driver},netdev={netdev_id},mac={mac}"));
            }
            NetworkMode::Disconnected => {
                // Attach NIC hardware with no backend (`hubport` omitted; use `user,restrict=on` or skip).
                // QEMU `-netdev user,id=...,restrict=on` isolates guest completely without outbound access.
                args.push("-netdev".into());
                args.push(format!("user,id={netdev_id},restrict=on"));
                args.push("-device".into());
                args.push(format!("{device_driver},netdev={netdev_id},mac={mac}"));
            }
        }
    }

    Ok(args)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use vm_core::PortForwardRule;

    #[test]
    fn builds_nat_and_isolated_nic_args_safely() {
        let nics = vec![
            NetworkAdapterConfig {
                id: "nic0".into(),
                name: "NAT".into(),
                mode: NetworkMode::Nat,
                network_id: Some("net-default-nat".into()),
                nic_model: NicModel::VirtioNet,
                mac_address: "52:54:00:11:22:33".into(),
                link_up: true,
                bridge_interface: None,
                port_forwards: vec![PortForwardRule {
                    id: "pf1".into(),
                    label: "SSH".into(),
                    protocol: "tcp".into(),
                    host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    host_port: 2222,
                    guest_port: 22,
                }],
            },
            NetworkAdapterConfig {
                id: "nic1".into(),
                name: "Lab".into(),
                mode: NetworkMode::Isolated,
                network_id: Some("net-cyber-lab".into()),
                nic_model: NicModel::E1000e,
                mac_address: "52:54:00:44:55:66".into(),
                link_up: true,
                bridge_interface: None,
                port_forwards: vec![],
            },
        ];

        let mut endpoints = ResolvedNicEndpoints::default();
        endpoints
            .isolated_switch_ports
            .insert("net-cyber-lab".into(), 45123);

        let args = build_qemu_nic_args(&nics, &endpoints).unwrap();
        assert!(args
            .iter()
            .any(|a| a.contains("hostfwd=tcp:127.0.0.1:2222-:22")));
        assert!(args
            .iter()
            .any(|a| a.contains("socket,id=net1,connect=127.0.0.1:45123")));
    }

    #[test]
    fn link_down_nic_forces_restricted_disconnected_backend() {
        let nics = vec![NetworkAdapterConfig {
            id: "nic0".into(),
            name: "Unplugged NAT".into(),
            mode: NetworkMode::Nat,
            network_id: Some("net-default-nat".into()),
            nic_model: NicModel::VirtioNet,
            mac_address: "52:54:00:aa:bb:cc".into(),
            link_up: false,
            bridge_interface: None,
            port_forwards: vec![PortForwardRule {
                id: "pf1".into(),
                label: "SSH".into(),
                protocol: "tcp".into(),
                host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                host_port: 2222,
                guest_port: 22,
            }],
        }];
        let args = build_qemu_nic_args(&nics, &ResolvedNicEndpoints::default()).unwrap();
        assert!(args.iter().any(|a| a == "user,id=net0,restrict=on"));
        assert!(!args.iter().any(|a| a.contains("hostfwd=")));
    }
}
