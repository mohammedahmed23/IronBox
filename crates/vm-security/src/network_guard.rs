use std::net::IpAddr;

use crate::error::SecurityError;

/// Enforces that management, QMP, display, and internal switch endpoints bind
/// strictly to loopback (`127.0.0.1` or `::1`).
pub fn ensure_loopback_ip(ip: IpAddr) -> Result<IpAddr, SecurityError> {
    if !ip.is_loopback() {
        return Err(SecurityError::NonLoopbackEndpoint(ip.to_string()));
    }
    Ok(ip)
}

/// Validates a non-privileged TCP/UDP port (1024..=65535).
pub fn validate_non_privileged_port(port: u16) -> Result<u16, SecurityError> {
    if port < 1024 {
        return Err(SecurityError::InvalidNetworkConfig(format!(
            "port {port} is privileged (< 1024) and disallowed by default"
        )));
    }
    Ok(port)
}

/// Validates a unicast, locally administered or standard IEEE 802 MAC address (`xx:xx:xx:xx:xx:xx`).
/// Rejects broadcast (`ff:ff:ff:ff:ff:ff`), all-zero, and multicast MAC addresses.
pub fn validate_mac_address(mac: &str) -> Result<String, SecurityError> {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 {
        return Err(SecurityError::InvalidNetworkConfig(format!(
            "MAC address '{mac}' must contain 6 colon-separated hex octets"
        )));
    }
    let mut octets = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(SecurityError::InvalidNetworkConfig(format!(
                "MAC octet '{part}' must be 2 hex characters"
            )));
        }
        octets[i] = u8::from_str_radix(part, 16).map_err(|_| {
            SecurityError::InvalidNetworkConfig(format!("invalid hex octet '{part}'"))
        })?;
    }
    if octets.iter().all(|&b| b == 0) || octets.iter().all(|&b| b == 0xff) {
        return Err(SecurityError::InvalidNetworkConfig(
            "MAC address cannot be all-zero or broadcast".into(),
        ));
    }
    if (octets[0] & 0x01) != 0 {
        return Err(SecurityError::InvalidNetworkConfig(
            "MAC address must be unicast (LSB of first octet must be 0)".into(),
        ));
    }
    Ok(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

/// Validates a NAT host-to-guest port forward rule. Host bindings are restricted to
/// loopback by default so guest services are not accidentally exposed on the LAN.
pub fn validate_port_forward(
    protocol: &str,
    host_ip: IpAddr,
    host_port: u16,
    guest_port: u16,
) -> Result<(), SecurityError> {
    if !matches!(protocol, "tcp" | "udp") {
        return Err(SecurityError::InvalidNetworkConfig(format!(
            "unsupported protocol '{protocol}' (expected 'tcp' or 'udp')"
        )));
    }
    ensure_loopback_ip(host_ip)?;
    validate_non_privileged_port(host_port)?;
    if guest_port == 0 {
        return Err(SecurityError::InvalidNetworkConfig(
            "guest port must be between 1 and 65535".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn loopback_enforcement() {
        assert!(ensure_loopback_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_ok());
        assert!(ensure_loopback_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_ok());
        assert!(ensure_loopback_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)).is_err());
        assert!(ensure_loopback_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))).is_err());
    }

    #[test]
    fn mac_validation() {
        assert_eq!(
            validate_mac_address("52:54:00:AB:CD:EF").unwrap(),
            "52:54:00:ab:cd:ef"
        );
        assert!(validate_mac_address("ff:ff:ff:ff:ff:ff").is_err());
        assert!(validate_mac_address("00:00:00:00:00:00").is_err());
        assert!(validate_mac_address("01:00:5e:00:00:01").is_err());
    }

    #[test]
    fn port_forward_validation() {
        assert!(validate_port_forward("tcp", IpAddr::V4(Ipv4Addr::LOCALHOST), 2222, 22).is_ok());
        assert!(validate_port_forward("tcp", IpAddr::V4(Ipv4Addr::UNSPECIFIED), 2222, 22).is_err());
        assert!(validate_port_forward("tcp", IpAddr::V4(Ipv4Addr::LOCALHOST), 80, 80).is_err());
    }
}
