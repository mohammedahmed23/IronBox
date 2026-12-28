use std::collections::HashMap;
use std::net::Ipv4Addr;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

const ETH_TYPE_IPV4: u16 = 0x0800;
const ETH_TYPE_ARP: u16 = 0x0806;
const IP_PROTO_UDP: u8 = 17;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const LEASE_DURATION_SECS: u32 = 3600;
const OFFER_TTL_SECS: i64 = 30;
const MAX_PENDING_OFFERS: usize = 64;

/// Locally administered virtual MAC owned by IronBox's embedded isolated-lab DHCP/ARP responder.
pub const VIRTUAL_DHCP_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xae, 0x61, 0x5d];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpLeaseRecord {
    pub mac_address: String,
    pub ip_address: String,
    pub hostname: Option<String>,
    pub leased_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct LeaseEntry {
    ip: Ipv4Addr,
    hostname: Option<String>,
    leased_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

/// Pure-Rust, zero-privilege RFC 2131 DHCPv4 + RFC 826 ARP responder embedded inside
/// air-gapped Isolated Lab virtual switches. All guest Ethernet frames are treated as
/// untrusted input and strictly bounds-checked.
pub struct EmbeddedLabDhcpServer {
    server_ip: Ipv4Addr,
    subnet_mask: Ipv4Addr,
    pool_start: u32,
    pool_end: u32,
    next_offset: u32,
    leases: HashMap<[u8; 6], LeaseEntry>,
    pending_offers: HashMap<[u8; 6], LeaseEntry>,
}

impl EmbeddedLabDhcpServer {
    /// Creates a DHCPv4 server from an IPv4 CIDR string (e.g., `"10.66.0.0/24"`).
    /// Falls back safely to `10.66.0.0/24` if the user enters a non-standard CIDR label.
    pub fn from_cidr(cidr: &str) -> Self {
        let (base_ip, prefix) = parse_ipv4_cidr(cidr).unwrap_or((Ipv4Addr::new(10, 66, 0, 0), 24));
        let prefix = prefix.clamp(16, 29);
        let mask_u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let network_u32 = u32::from(base_ip) & mask_u32;
        let broadcast_u32 = network_u32 | !mask_u32;
        let server_ip = Ipv4Addr::from(network_u32 + 1);
        let host_count = broadcast_u32.saturating_sub(network_u32);
        let pool_start = if host_count > 120 {
            network_u32 + 100
        } else {
            network_u32 + 2
        };
        let pool_end = broadcast_u32.saturating_sub(1).max(pool_start);

        Self {
            server_ip,
            subnet_mask: Ipv4Addr::from(mask_u32),
            pool_start,
            pool_end,
            next_offset: 0,
            leases: HashMap::new(),
            pending_offers: HashMap::new(),
        }
    }

    pub fn server_ip(&self) -> Ipv4Addr {
        self.server_ip
    }

    pub fn active_leases(&self) -> Vec<DhcpLeaseRecord> {
        let now = Utc::now();
        let mut list: Vec<DhcpLeaseRecord> = self
            .leases
            .iter()
            .filter(|(_, e)| e.expires_at > now)
            .map(|(mac, e)| DhcpLeaseRecord {
                mac_address: format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                ),
                ip_address: e.ip.to_string(),
                hostname: e.hostname.clone(),
                leased_at: e.leased_at,
                expires_at: e.expires_at,
            })
            .collect();
        list.sort_by(|a, b| a.ip_address.cmp(&b.ip_address));
        list
    }

    /// Inspects an incoming guest Ethernet frame and optionally produces an Ethernet reply
    /// frame (ARP Reply for the virtual server IP, or DHCP Offer / Ack).
    pub fn handle_ethernet_frame(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 14 {
            return None;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_TYPE_ARP => self.handle_arp(frame),
            ETH_TYPE_IPV4 => self.handle_ipv4_dhcp(frame),
            _ => None,
        }
    }

    fn handle_arp(&self, frame: &[u8]) -> Option<Vec<u8>> {
        // 14-byte Ethernet header + 28-byte IPv4 ARP payload = 42 bytes minimum
        if frame.len() < 42 {
            return None;
        }
        let arp = &frame[14..42];
        let htype = u16::from_be_bytes([arp[0], arp[1]]);
        let ptype = u16::from_be_bytes([arp[2], arp[3]]);
        let oper = u16::from_be_bytes([arp[6], arp[7]]);
        if htype != 1 || ptype != ETH_TYPE_IPV4 || oper != 1 {
            return None;
        }
        let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
        if target_ip != self.server_ip {
            return None;
        }

        let sender_mac = &arp[8..14];
        let sender_ip = &arp[14..18];

        let mut reply = Vec::with_capacity(42);
        // Ethernet header: dst = requester MAC, src = virtual DHCP MAC, type = ARP
        reply.extend_from_slice(sender_mac);
        reply.extend_from_slice(&VIRTUAL_DHCP_MAC);
        reply.extend_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        // ARP Reply payload
        reply.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
        reply.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes()); // IPv4
        reply.push(6); // HLEN
        reply.push(4); // PLEN
        reply.extend_from_slice(&2u16.to_be_bytes()); // Reply
        reply.extend_from_slice(&VIRTUAL_DHCP_MAC);
        reply.extend_from_slice(&self.server_ip.octets());
        reply.extend_from_slice(sender_mac);
        reply.extend_from_slice(sender_ip);
        Some(reply)
    }

    fn handle_ipv4_dhcp(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 14 + 20 + 8 + 240 {
            return None;
        }
        let ip = &frame[14..];
        let version = ip[0] >> 4;
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if version != 4 || ihl < 20 || ip.len() < ihl + 8 {
            return None;
        }
        if ip[9] != IP_PROTO_UDP {
            return None;
        }
        let udp = &ip[ihl..];
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        if src_port != DHCP_CLIENT_PORT || dst_port != DHCP_SERVER_PORT {
            return None;
        }
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if udp_len < 8 + 240 || udp.len() < udp_len {
            return None;
        }

        let bootp = &udp[8..udp_len];
        if bootp[0] != 1 || bootp[1] != 1 || bootp[2] != 6 {
            return None; // Only handle BOOTREQUEST for 6-byte Ethernet MACs
        }
        if bootp[236..240] != DHCP_MAGIC_COOKIE {
            return None;
        }

        let xid = &bootp[4..8];
        let flags = u16::from_be_bytes([bootp[10], bootp[11]]);
        let mut client_mac = [0u8; 6];
        client_mac.copy_from_slice(&bootp[28..34]);

        // Reject invalid broadcast/multicast/zero client MACs and require L2 Ethernet source MAC
        // to match BOOTP chaddr on direct (non-relayed) frames to block spoofed lease exhaustion
        // and forged DHCPRELEASE attacks.
        if (client_mac[0] & 0x01) != 0 || client_mac == [0u8; 6] {
            return None;
        }
        let giaddr = &bootp[24..28];
        if giaddr == [0u8; 4] && &frame[6..12] != client_mac.as_slice() {
            return None;
        }

        // Parse DHCP options safely
        let mut msg_type: Option<u8> = None;
        let mut hostname: Option<String> = None;
        let mut i = 240;
        while i < bootp.len() {
            let code = bootp[i];
            i += 1;
            if code == 0 {
                continue; // Pad
            }
            if code == 255 {
                break; // End
            }
            if i >= bootp.len() {
                break;
            }
            let len = bootp[i] as usize;
            i += 1;
            if i + len > bootp.len() {
                break;
            }
            let data = &bootp[i..i + len];
            i += len;

            match code {
                53 if len == 1 => msg_type = Some(data[0]),
                12 if !data.is_empty() && len <= 64 => {
                    let s: String = data
                        .iter()
                        .copied()
                        .filter(|b| b.is_ascii_graphic() || *b == b'-')
                        .map(char::from)
                        .collect();
                    if !s.is_empty() {
                        hostname = Some(s);
                    }
                }
                _ => {}
            }
        }

        match msg_type? {
            1 => {
                // DHCPDISCOVER -> short-lived DHCPOFFER (2) without committing a 1-hour lease
                let offered_ip = self.offer_ip(client_mac, hostname)?;
                Some(self.build_dhcp_reply_frame(xid, flags, client_mac, offered_ip, 2))
            }
            3 => {
                // DHCPREQUEST -> commit confirmed lease & send DHCPACK (5)
                let assigned_ip = self.commit_lease(client_mac, hostname)?;
                Some(self.build_dhcp_reply_frame(xid, flags, client_mac, assigned_ip, 5))
            }
            7 => {
                // DHCPRELEASE (Ethernet source MAC verified above)
                self.leases.remove(&client_mac);
                self.pending_offers.remove(&client_mac);
                None
            }
            _ => None,
        }
    }

    fn find_free_ip(&mut self, now: DateTime<Utc>) -> Option<Ipv4Addr> {
        self.leases.retain(|_, e| e.expires_at > now);
        self.pending_offers.retain(|_, e| e.expires_at > now);

        let pool_size = self
            .pool_end
            .saturating_sub(self.pool_start)
            .saturating_add(1);
        for step in 0..pool_size {
            let offset = (self.next_offset + step) % pool_size;
            let candidate = Ipv4Addr::from(self.pool_start + offset);
            let in_use = self.leases.values().any(|e| e.ip == candidate)
                || self.pending_offers.values().any(|e| e.ip == candidate);
            if !in_use {
                self.next_offset = (offset + 1) % pool_size;
                return Some(candidate);
            }
        }
        None
    }

    fn offer_ip(&mut self, mac: [u8; 6], hostname: Option<String>) -> Option<Ipv4Addr> {
        let now = Utc::now();
        if let Some(existing) = self.leases.get(&mac) {
            if existing.expires_at > now {
                return Some(existing.ip);
            }
        }
        if let Some(pending) = self.pending_offers.get_mut(&mac) {
            if pending.expires_at > now {
                if hostname.is_some() {
                    pending.hostname = hostname;
                }
                pending.expires_at = now + Duration::seconds(OFFER_TTL_SECS);
                return Some(pending.ip);
            }
        }

        self.pending_offers.retain(|_, e| e.expires_at > now);
        if self.pending_offers.len() >= MAX_PENDING_OFFERS {
            // Evict the oldest pending offer to prevent DISCOVER table exhaustion
            if let Some(oldest_mac) = self
                .pending_offers
                .iter()
                .min_by_key(|(_, e)| e.leased_at)
                .map(|(k, _)| *k)
            {
                self.pending_offers.remove(&oldest_mac);
            }
        }

        let candidate = self.find_free_ip(now)?;
        self.pending_offers.insert(
            mac,
            LeaseEntry {
                ip: candidate,
                hostname,
                leased_at: now,
                expires_at: now + Duration::seconds(OFFER_TTL_SECS),
            },
        );
        Some(candidate)
    }

    fn commit_lease(&mut self, mac: [u8; 6], hostname: Option<String>) -> Option<Ipv4Addr> {
        let now = Utc::now();
        let expires = now + Duration::seconds(i64::from(LEASE_DURATION_SECS));

        if let Some(entry) = self.leases.get_mut(&mac) {
            if hostname.is_some() {
                entry.hostname = hostname;
            }
            entry.leased_at = now;
            entry.expires_at = expires;
            return Some(entry.ip);
        }

        if let Some(pending) = self.pending_offers.remove(&mac) {
            if pending.expires_at > now && !self.leases.values().any(|e| e.ip == pending.ip) {
                let ip = pending.ip;
                self.leases.insert(
                    mac,
                    LeaseEntry {
                        ip,
                        hostname: hostname.or(pending.hostname),
                        leased_at: now,
                        expires_at: expires,
                    },
                );
                return Some(ip);
            }
        }

        let candidate = self.find_free_ip(now)?;
        self.leases.insert(
            mac,
            LeaseEntry {
                ip: candidate,
                hostname,
                leased_at: now,
                expires_at: expires,
            },
        );
        Some(candidate)
    }

    fn build_dhcp_reply_frame(
        &self,
        xid: &[u8],
        flags: u16,
        client_mac: [u8; 6],
        yiaddr: Ipv4Addr,
        dhcp_msg_type: u8,
    ) -> Vec<u8> {
        let mut bootp = vec![0u8; 240];
        bootp[0] = 2; // BOOTREPLY
        bootp[1] = 1; // Ethernet
        bootp[2] = 6; // MAC len
        bootp[4..8].copy_from_slice(xid);
        bootp[10..12].copy_from_slice(&flags.to_be_bytes());
        bootp[16..20].copy_from_slice(&yiaddr.octets());
        bootp[20..24].copy_from_slice(&self.server_ip.octets());
        bootp[28..34].copy_from_slice(&client_mac);
        bootp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        // DHCP Options (no default gateway pushed because isolated lab is intentionally air-gapped)
        let mut opts = Vec::with_capacity(64);
        // Option 53: DHCP Message Type
        opts.extend_from_slice(&[53, 1, dhcp_msg_type]);
        // Option 54: Server Identifier
        opts.extend_from_slice(&[54, 4]);
        opts.extend_from_slice(&self.server_ip.octets());
        // Option 51: IP Address Lease Time
        opts.extend_from_slice(&[51, 4]);
        opts.extend_from_slice(&LEASE_DURATION_SECS.to_be_bytes());
        // Option 1: Subnet Mask
        opts.extend_from_slice(&[1, 4]);
        opts.extend_from_slice(&self.subnet_mask.octets());
        // Option 255: End
        opts.push(255);
        bootp.extend_from_slice(&opts);

        // Minimum BOOTP payload padding (300 bytes) for maximum guest OS compatibility
        if bootp.len() < 300 {
            bootp.resize(300, 0);
        }

        let broadcast_flag = (flags & 0x8000) != 0;
        let dst_ip = if broadcast_flag {
            Ipv4Addr::BROADCAST
        } else {
            yiaddr
        };
        let dst_mac = if broadcast_flag {
            [0xff; 6]
        } else {
            client_mac
        };

        let udp_len = (8 + bootp.len()) as u16;
        let mut udp = Vec::with_capacity(udp_len as usize);
        udp.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        udp.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        udp.extend_from_slice(&bootp);

        let udp_csum = ipv4_udp_checksum(self.server_ip, dst_ip, &udp);
        udp[6..8].copy_from_slice(&udp_csum.to_be_bytes());

        let total_ip_len = (20 + udp.len()) as u16;
        let mut ip_hdr = [0u8; 20];
        ip_hdr[0] = 0x45; // IPv4, IHL=5
        ip_hdr[2..4].copy_from_slice(&total_ip_len.to_be_bytes());
        ip_hdr[8] = 64; // TTL
        ip_hdr[9] = IP_PROTO_UDP;
        ip_hdr[12..16].copy_from_slice(&self.server_ip.octets());
        ip_hdr[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = ones_complement_checksum(&ip_hdr);
        ip_hdr[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let mut frame = Vec::with_capacity(14 + ip_hdr.len() + udp.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&VIRTUAL_DHCP_MAC);
        frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        frame.extend_from_slice(&ip_hdr);
        frame.extend_from_slice(&udp);
        frame
    }
}

fn parse_ipv4_cidr(cidr: &str) -> Option<(Ipv4Addr, u32)> {
    let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    Some((ip, prefix))
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + udp_segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IP_PROTO_UDP);
    pseudo.extend_from_slice(&(udp_segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(udp_segment);
    let csum = ones_complement_checksum(&pseudo);
    if csum == 0 {
        0xffff
    } else {
        csum
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn build_client_dhcp_frame(client_mac: [u8; 6], msg_type: u8, hostname: &str) -> Vec<u8> {
        let mut bootp = vec![0u8; 240];
        bootp[0] = 1; // BOOTREQUEST
        bootp[1] = 1;
        bootp[2] = 6;
        bootp[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        bootp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast
        bootp[28..34].copy_from_slice(&client_mac);
        bootp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        bootp.extend_from_slice(&[53, 1, msg_type]);
        bootp.push(12);
        bootp.push(hostname.len() as u8);
        bootp.extend_from_slice(hostname.as_bytes());
        bootp.push(255);

        let udp_len = (8 + bootp.len()) as u16;
        let mut udp = Vec::new();
        udp.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        udp.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(&bootp);

        let ip_len = (20 + udp.len()) as u16;
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
        ip[8] = 64;
        ip[9] = IP_PROTO_UDP;
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]);

        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xff; 6]);
        frame.extend_from_slice(&client_mac);
        frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&udp);
        frame
    }

    #[test]
    fn dhcp_dora_assigns_deterministic_ip_and_records_hostname() {
        let mut server = EmbeddedLabDhcpServer::from_cidr("10.66.0.0/24");
        assert_eq!(server.server_ip(), Ipv4Addr::new(10, 66, 0, 1));

        let kali_mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0x01];
        let discover = build_client_dhcp_frame(kali_mac, 1, "kali-redteam");
        let offer = server.handle_ethernet_frame(&discover).unwrap();
        // Verify OFFER payload yiaddr == 10.66.0.100 and DHCP msg type == 2 (DHCPOFFER)
        let offer_bootp = &offer[14 + 20 + 8..];
        assert_eq!(&offer_bootp[16..20], &[10, 66, 0, 100]);
        assert_eq!(&offer_bootp[240..243], &[53, 1, 2]);

        let request = build_client_dhcp_frame(kali_mac, 3, "kali-redteam");
        let ack = server.handle_ethernet_frame(&request).unwrap();
        let ack_bootp = &ack[14 + 20 + 8..];
        assert_eq!(&ack_bootp[16..20], &[10, 66, 0, 100]);
        assert_eq!(&ack_bootp[240..243], &[53, 1, 5]);

        let leases = server.active_leases();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip_address, "10.66.0.100");
        assert_eq!(leases[0].hostname.as_deref(), Some("kali-redteam"));
    }

    #[test]
    fn arp_responder_answers_for_virtual_dhcp_ip() {
        let mut server = EmbeddedLabDhcpServer::from_cidr("10.66.0.0/24");
        let client_mac = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];
        let mut arp_req = Vec::new();
        arp_req.extend_from_slice(&[0xff; 6]);
        arp_req.extend_from_slice(&client_mac);
        arp_req.extend_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        arp_req.extend_from_slice(&1u16.to_be_bytes());
        arp_req.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        arp_req.push(6);
        arp_req.push(4);
        arp_req.extend_from_slice(&1u16.to_be_bytes()); // Request
        arp_req.extend_from_slice(&client_mac);
        arp_req.extend_from_slice(&[10, 66, 0, 100]);
        arp_req.extend_from_slice(&[0; 6]);
        arp_req.extend_from_slice(&[10, 66, 0, 1]);

        let reply = server.handle_ethernet_frame(&arp_req).unwrap();
        assert_eq!(&reply[0..6], &client_mac);
        assert_eq!(&reply[6..12], &VIRTUAL_DHCP_MAC);
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 2); // ARP Reply
    }
}
