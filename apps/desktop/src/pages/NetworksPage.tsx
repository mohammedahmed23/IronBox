import { useEffect, useState } from "react";
import { Circle, Network, Plus, RefreshCw, Shield, Square, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type {
  BridgedGuidance,
  HostNetworkAdapter,
  NetworkMode,
  SwitchMetrics,
  VirtualNetwork,
  VmWithStatus,
} from "../api/types";
import { formatBytes } from "../utils/format";

interface NetworksPageProps {
  networks: VirtualNetwork[];
  vms: VmWithStatus[];
  onReloadNetworks: () => Promise<void>;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function NetworksPage({ networks, vms, onReloadNetworks, notify }: NetworksPageProps) {
  const [adapters, setAdapters] = useState<HostNetworkAdapter[]>([]);
  const [guidance, setGuidance] = useState<BridgedGuidance | null>(null);
  const [metrics, setMetrics] = useState<SwitchMetrics[]>([]);

  const [name, setName] = useState("");
  const [mode, setMode] = useState<NetworkMode>("isolated");
  const [cidr, setCidr] = useState("10.77.0.0/24");
  const [dhcpEnabled, setDhcpEnabled] = useState(true);
  const [description, setDescription] = useState("");
  const [bridgeIface, setBridgeIface] = useState("");

  async function refreshNetDiag() {
    try {
      const [a, g, m] = await Promise.all([
        api.listHostAdapters(),
        api.getBridgedGuidance(),
        api.getSwitchMetrics(),
      ]);
      setAdapters(a);
      setGuidance(g);
      setMetrics(m);
    } catch {
      // ignore if outside Tauri
    }
  }

  useEffect(() => {
    refreshNetDiag();
    const t = window.setInterval(() => {
      api.getSwitchMetrics().then(setMetrics).catch(() => {});
    }, 2500);
    return () => window.clearInterval(t);
  }, []);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api.createNetwork({
        name: name.trim(),
        mode,
        cidr: cidr.trim(),
        dhcp_enabled: mode === "nat" || (mode === "isolated" && dhcpEnabled),
        bridge_interface: mode === "bridged" ? bridgeIface.trim() || null : null,
        description: description.trim(),
      });
      setName("");
      setDescription("");
      notify("success", "Virtual network created.");
      await onReloadNetworks();
    } catch (err) {
      notify("error", String(err));
    }
  }

  async function handleDelete(id: string) {
    try {
      await api.deleteNetwork(id);
      notify("info", "Virtual network removed.");
      await onReloadNetworks();
      await refreshNetDiag();
    } catch (err) {
      notify("error", String(err));
    }
  }

  async function handleTogglePcap(netId: string, active: boolean) {
    try {
      if (active) {
        const st = await api.stopNetworkPcap(netId);
        notify(
          "success",
          `Stopped PCAP capture (${st.packets} packets saved to ${st.path ?? "captures folder"}).`
        );
      } else {
        const st = await api.startNetworkPcap(netId);
        notify(
          "info",
          `Recording live Ethernet traffic to ${st.path ?? "captures/*.pcap"} (Wireshark-ready).`
        );
      }
      await refreshNetDiag();
    } catch (err) {
      notify("error", String(err));
    }
  }

  return (
    <div className="page-scroll">
      <div className="page-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">Virtual Networks & Packet Capture</h1>
            <p className="page-subtitle">
              NAT defaults, air-gapped cybersecurity switches with live Wireshark .pcap capture, and
              visual lab topology
            </p>
          </div>
          <button className="btn" onClick={refreshNetDiag}>
            <RefreshCw size={14} /> Refresh Adapters & Switch Stats
          </button>
        </div>

        <div className="stack">
          {/* Interactive Visual Network Topology Map */}
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Live Network Topology Map</h2>
                <p className="card-desc">
                  Visual overview of virtual switches, NAT gateways, and attached VMs
                </p>
              </div>
            </div>
            <div className="vm-card-grid">
              {networks.map((net) => {
                const attached = vms.filter((vm) =>
                  vm.config.nics.some(
                    (nic) =>
                      nic.network_id === net.id ||
                      (net.id === "net-default-nat" && nic.mode === "nat" && !nic.network_id)
                  )
                );
                const sw = metrics.find((m) => m.network_id === net.id);
                return (
                  <div
                    key={net.id}
                    style={{
                      padding: 14,
                      borderRadius: "var(--radius-md)",
                      background: "var(--bg-input)",
                      border: "1px solid var(--border-subtle)",
                    }}
                    className="stack"
                  >
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 14 }}>{net.name}</div>
                        <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                          {net.cidr} · {net.mode.toUpperCase()}
                          {sw?.pcap.active ? " · ● REC PCAP" : ""}
                        </div>
                      </div>
                      <span
                        className={`badge ${
                          net.mode === "isolated"
                            ? "badge-running"
                            : net.mode === "bridged"
                            ? "badge-warn"
                            : "badge-info"
                        }`}
                      >
                        {attached.length} VM{attached.length === 1 ? "" : "s"}
                      </span>
                    </div>

                    {attached.length === 0 ? (
                      <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                        No VMs attached to this segment yet.
                      </div>
                    ) : (
                      <div className="stack" style={{ gap: 6 }}>
                        {attached.map((vm) => {
                          const nic = vm.config.nics.find(
                            (n) =>
                              n.network_id === net.id ||
                              (net.id === "net-default-nat" && n.mode === "nat")
                          );
                          const lease = sw?.dhcp_leases.find(
                            (l) => l.mac_address.toLowerCase() === nic?.mac_address.toLowerCase()
                          );
                          return (
                            <div
                              key={vm.config.id}
                              className="row"
                              style={{
                                justifyContent: "space-between",
                                padding: "6px 10px",
                                borderRadius: 6,
                                background: "var(--bg-surface)",
                                border: "1px solid var(--border-subtle)",
                                fontSize: 12,
                              }}
                            >
                              <span className="row" style={{ gap: 7 }}>
                                <span
                                  className={`dot ${
                                    vm.runtime.state === "running"
                                      ? "running-pulse"
                                      : vm.runtime.state === "paused"
                                      ? "paused"
                                      : "stopped"
                                  }`}
                                />
                                <strong>{vm.config.name}</strong>
                              </span>
                              <span className="mono" style={{ fontSize: 11, color: "var(--accent)" }}>
                                {lease?.ip_address ??
                                  vm.runtime.guest_ips[0] ??
                                  nic?.mac_address ??
                                  "—"}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          <div className="card" style={{ padding: 0 }}>
            <div style={{ padding: "14px 18px", borderBottom: "1px solid var(--border-subtle)" }}>
              <h2 className="card-title">Configured Virtual Networks ({networks.length})</h2>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Mode</th>
                    <th>Subnet / Interface</th>
                    <th>Live Switch Metrics & PCAP</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {networks.map((n) => {
                    const sw = metrics.find((m) => m.network_id === n.id);
                    return (
                      <tr key={n.id}>
                        <td style={{ fontWeight: 600 }}>
                          {n.name}{" "}
                          {n.is_builtin && (
                            <span className="badge badge-info" style={{ marginLeft: 6 }}>
                              Built-in
                            </span>
                          )}
                          <div style={{ fontSize: 12, fontWeight: 400, color: "var(--text-secondary)" }}>
                            {n.description}
                          </div>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              n.mode === "isolated"
                                ? "badge-running"
                                : n.mode === "bridged"
                                ? "badge-warn"
                                : "badge-stopped"
                            }`}
                          >
                            {n.mode.toUpperCase()}
                          </span>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {n.bridge_interface ? `TAP: ${n.bridge_interface}` : n.cidr}
                        </td>
                        <td className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                          {sw ? (
                            <div className="stack" style={{ gap: 4 }}>
                              <span>
                                127.0.0.1:{sw.listen_port} · {sw.connected_ports} ports ·{" "}
                                {sw.dhcp_enabled
                                  ? `DHCP (${sw.dhcp_leases.length} leases)`
                                  : "Static"}{" "}
                                · {sw.frames_forwarded} frames ({formatBytes(sw.bytes_forwarded)})
                              </span>
                              {sw.pcap.active && (
                                <span style={{ color: "var(--rose)", fontWeight: 600 }}>
                                  ● Recording PCAP: {sw.pcap.packets} pkts (
                                  {formatBytes(sw.pcap.bytes)})
                                </span>
                              )}
                            </div>
                          ) : n.mode === "isolated" ? (
                            n.dhcp_enabled ? (
                              "Built-in DHCPv4 ready (starts with VM)"
                            ) : (
                              "Static L2 switch (starts with VM)"
                            )
                          ) : (
                            "—"
                          )}
                        </td>
                        <td style={{ textAlign: "right" }}>
                          <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                            {n.mode === "isolated" && sw && (
                              <button
                                className={`btn btn-sm ${
                                  sw.pcap.active ? "btn-danger" : "btn-primary"
                                }`}
                                onClick={() => handleTogglePcap(n.id, sw.pcap.active)}
                                title="Record live Wireshark-compatible .pcap traffic from this air-gapped switch"
                              >
                                {sw.pcap.active ? (
                                  <>
                                    <Square size={12} /> Stop PCAP
                                  </>
                                ) : (
                                  <>
                                    <Circle size={12} /> Record PCAP
                                  </>
                                )}
                              </button>
                            )}
                            {!n.is_builtin && (
                              <button
                                className="btn btn-sm btn-danger"
                                onClick={() => handleDelete(n.id)}
                              >
                                <Trash2 size={13} />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {metrics.some((m) => m.dhcp_leases.length > 0) && (
            <div className="card" style={{ padding: 0 }}>
              <div style={{ padding: "14px 18px", borderBottom: "1px solid var(--border-subtle)" }}>
                <h2 className="card-title">Active Isolated Lab DHCPv4 Leases</h2>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Lab Network</th>
                      <th>Assigned IP</th>
                      <th>Guest MAC</th>
                      <th>Guest Hostname</th>
                      <th>Expires</th>
                    </tr>
                  </thead>
                  <tbody>
                    {metrics.flatMap((m) =>
                      m.dhcp_leases.map((lease) => (
                        <tr key={`${m.network_id}-${lease.mac_address}`}>
                          <td>{m.network_id}</td>
                          <td className="mono" style={{ fontWeight: 600, color: "var(--accent)" }}>
                            {lease.ip_address}
                          </td>
                          <td className="mono">{lease.mac_address}</td>
                          <td>{lease.hostname ?? "—"}</td>
                          <td style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                            {new Date(lease.expires_at).toLocaleTimeString()}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="two-col">
            <div className="card">
              <h2 className="card-title" style={{ marginBottom: 12 }}>
                Create Isolated Lab or Bridged Network
              </h2>
              <form className="stack" onSubmit={handleCreate}>
                <div className="field">
                  <label>Network Name</label>
                  <input
                    className="input"
                    required
                    placeholder="e.g., RedTeam Segment B"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
                <div className="form-grid">
                  <div className="field">
                    <label>Mode</label>
                    <select
                      className="select"
                      value={mode}
                      onChange={(e) => setMode(e.target.value as NetworkMode)}
                    >
                      <option value="isolated">Isolated Lab (Air-Gapped L2 Switch)</option>
                      <option value="nat">NAT (User-mode SLIRP)</option>
                      <option value="bridged">Bridged (TAP-Windows)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label>Planned Subnet Label (CIDR)</label>
                    <input
                      className="input mono"
                      value={cidr}
                      onChange={(e) => setCidr(e.target.value)}
                    />
                  </div>
                </div>
                {mode === "isolated" && (
                  <label className="row" style={{ cursor: "pointer", fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={dhcpEnabled}
                      onChange={(e) => setDhcpEnabled(e.target.checked)}
                    />
                    <span>
                      Enable built-in pure-Rust DHCPv4 & ARP server on this air-gapped lab switch
                      (zero admin rights)
                    </span>
                  </label>
                )}
                {mode === "bridged" && (
                  <div className="field">
                    <label>Host TAP-Windows Adapter Name</label>
                    <input
                      className="input mono"
                      placeholder="e.g., IronBoxTap0"
                      value={bridgeIface}
                      onChange={(e) => setBridgeIface(e.target.value)}
                    />
                  </div>
                )}
                <div className="field">
                  <label>Description</label>
                  <input
                    className="input"
                    placeholder="Purpose and topology notes"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                  />
                </div>
                <div>
                  <button type="submit" className="btn btn-primary" disabled={!name.trim()}>
                    <Plus size={14} /> Create Virtual Network
                  </button>
                </div>
              </form>
            </div>

            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Windows Privilege & Bridged Networking Policy</h2>
                <Shield size={16} color="var(--accent)" />
              </div>
              {guidance && (
                <div className="stack" style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  <div className="banner banner-info">
                    <Network size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                    <div>{guidance.summary}</div>
                  </div>
                  <div>
                    {guidance.steps.map((s, idx) => (
                      <div key={idx} style={{ marginBottom: 4 }}>
                        {s}
                      </div>
                    ))}
                  </div>
                  <div className="banner banner-warn">{guidance.wifi_caveat}</div>
                </div>
              )}
              {adapters.length > 0 && (
                <div style={{ marginTop: 12 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>
                    Detected Host Adapters ({adapters.length})
                  </div>
                  <div className="log-terminal" style={{ maxHeight: 140 }}>
                    {adapters
                      .map(
                        (a) =>
                          `${a.name} — ${a.description} [${a.status}]${
                            a.is_tap_windows ? " (TAP)" : ""
                          }`
                      )
                      .join("\n")}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
