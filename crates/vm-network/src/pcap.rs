use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::NetworkError;

const PCAP_MAGIC_LE: u32 = 0xa1b2_c3d4;
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;
const PCAP_SNAPLEN: u32 = 65_535;
const PCAP_LINKTYPE_ETHERNET: u32 = 1;
const MAX_PCAP_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB host disk safety cap

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PcapCaptureStatus {
    pub active: bool,
    pub path: Option<PathBuf>,
    pub packets: u64,
    pub bytes: u64,
}

/// Pure-Rust standard libpcap (`LINKTYPE_ETHERNET`) packet capture writer for
/// Wireshark/tshark inspection of air-gapped cybersecurity lab switches.
pub struct PcapCaptureWriter {
    path: PathBuf,
    writer: BufWriter<File>,
    packets: u64,
    bytes: u64,
    cap_reached: bool,
}

impl PcapCaptureWriter {
    pub fn create(path: &Path) -> Result<Self, NetworkError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        let mut writer = BufWriter::new(file);

        // Standard 24-byte libpcap global header (little-endian)
        let mut hdr = [0u8; 24];
        hdr[0..4].copy_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
        hdr[4..6].copy_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
        hdr[6..8].copy_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
        hdr[8..12].copy_from_slice(&0i32.to_le_bytes()); // thiszone
        hdr[12..16].copy_from_slice(&0u32.to_le_bytes()); // sigfigs
        hdr[16..20].copy_from_slice(&PCAP_SNAPLEN.to_le_bytes());
        hdr[20..24].copy_from_slice(&PCAP_LINKTYPE_ETHERNET.to_le_bytes());
        writer.write_all(&hdr)?;
        writer.flush()?;

        Ok(Self {
            path: path.to_path_buf(),
            writer,
            packets: 0,
            bytes: 24,
            cap_reached: false,
        })
    }

    pub fn write_frame(&mut self, frame: &[u8]) -> Result<(), NetworkError> {
        if self.cap_reached {
            return Ok(());
        }
        let orig_len = frame.len() as u32;
        let incl_len = orig_len.min(PCAP_SNAPLEN);
        let next_bytes = self.bytes.saturating_add(16 + u64::from(incl_len));
        if next_bytes > MAX_PCAP_BYTES {
            self.cap_reached = true;
            let _ = self.writer.flush();
            return Ok(());
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ts_sec = now.as_secs() as u32;
        let ts_usec = now.subsec_micros();

        let mut rec = [0u8; 16];
        rec[0..4].copy_from_slice(&ts_sec.to_le_bytes());
        rec[4..8].copy_from_slice(&ts_usec.to_le_bytes());
        rec[8..12].copy_from_slice(&incl_len.to_le_bytes());
        rec[12..16].copy_from_slice(&orig_len.to_le_bytes());

        self.writer.write_all(&rec)?;
        self.writer.write_all(&frame[..incl_len as usize])?;
        self.packets += 1;
        self.bytes = next_bytes;
        if self.packets % 32 == 0 {
            self.writer.flush()?;
        }
        Ok(())
    }

    pub fn status(&self) -> PcapCaptureStatus {
        PcapCaptureStatus {
            active: !self.cap_reached,
            path: Some(self.path.clone()),
            packets: self.packets,
            bytes: self.bytes,
        }
    }
}

impl Drop for PcapCaptureWriter {
    fn drop(&mut self) {
        let _ = self.writer.flush();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn writes_valid_wireshark_libpcap_header_and_ethernet_packet() {
        let dir = tempdir().unwrap();
        let pcap_path = dir.path().join("lab.pcap");
        let mut cap = PcapCaptureWriter::create(&pcap_path).unwrap();

        let frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x52, 0x54, 0, 1, 2, 3, 0x08, 0x06,
        ];
        cap.write_frame(&frame).unwrap();
        let st = cap.status();
        assert_eq!(st.packets, 1);
        assert_eq!(st.bytes, 24 + 16 + 14);
        drop(cap);

        let raw = std::fs::read(&pcap_path).unwrap();
        assert_eq!(
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            PCAP_MAGIC_LE
        );
        assert_eq!(u32::from_le_bytes(raw[20..24].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(raw[32..36].try_into().unwrap()), 14);
        assert_eq!(&raw[40..54], &frame[..]);
    }
}
