import { useEffect, useState } from "react";
import { Activity, CheckCircle2, FileText, Monitor, RefreshCw, ShieldCheck, ShieldX } from "lucide-react";
import { api } from "../api/client";
import type {
  AuditEntry,
  DisplayArchitectureEvaluation,
  HostDiagnosticsReport,
  VmLogEntry,
  VmWithStatus,
} from "../api/types";
import { formatTimestamp } from "../utils/format";

interface DiagnosticsPageProps {
  vms: VmWithStatus[];
  diagnostics: HostDiagnosticsReport | null;
  onRefreshDiagnostics: () => Promise<void>;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

type HealthTab = "health" | "logs" | "audit" | "display";

export function DiagnosticsPage({
  vms,
  diagnostics,
  onRefreshDiagnostics,
  notify,
}: DiagnosticsPageProps) {
  const [tab, setTab] = useState<HealthTab>("health");
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  const [displayEval, setDisplayEval] = useState<DisplayArchitectureEvaluation | null>(null);
  const [logVmId, setLogVmId] = useState<string>(vms[0]?.config.id ?? "");
  const [vmLogs, setVmLogs] = useState<VmLogEntry[]>([]);

  async function loadAll() {
    try {
      const [a, v, d] = await Promise.all([
        api.getAuditLog(100),
        api.verifyAuditChain(),
        api.getDisplayArchitecture(),
      ]);
      setAudit(a);
      setChainValid(v);
      setDisplayEval(d);
      if (logVmId) {
        setVmLogs(await api.getVmLogs(logVmId));
      }
    } catch (e) {
      notify("error", String(e));
    }
  }

  useEffect(() => {
    if (!logVmId || !vms.some((v) => v.config.id === logVmId)) {
      if (vms[0]) setLogVmId(vms[0].config.id);
    }
  }, [vms, logVmId]);

  useEffect(() => {
    loadAll();
  }, [logVmId]);

  const failCount = diagnostics?.checks.filter((c) => c.severity === "fail").length ?? 0;

  return (
    <div className="page-scroll">
      <div className="page-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">System Health & Logs</h1>
            <p className="page-subtitle">
              Verify Windows WHPX acceleration, QEMU, UEFI firmware, machine logs, and security
              audit history
            </p>
          </div>
          <button
            className="btn"
            onClick={async () => {
              await onRefreshDiagnostics();
              await loadAll();
              notify("info", "System health checks refreshed.");
            }}
          >
            <RefreshCw size={14} /> Run Checks Again
          </button>
        </div>

        {diagnostics && (
          <div
            className={`banner ${failCount === 0 ? "banner-success" : "banner-warn"}`}
            style={{ marginBottom: 18, alignItems: "center" }}
          >
            <CheckCircle2 size={18} style={{ flexShrink: 0 }} />
            <div style={{ flex: 1 }}>
              <strong>
                {failCount === 0
                  ? "Your PC is healthy and ready for hardware-accelerated virtual machines"
                  : `${failCount} check needs attention before starting machines`}
              </strong>
              <div style={{ fontSize: 12.5, opacity: 0.9, marginTop: 2 }}>
                {diagnostics.host.cpu_brand} · {diagnostics.host.physical_cores} cores /{" "}
                {diagnostics.host.logical_cpus} threads ·{" "}
                {diagnostics.qemu.qemu_version ?? "QEMU not detected"}
              </div>
            </div>
          </div>
        )}

        <div className="tab-strip">
          <button
            className={`tab-btn ${tab === "health" ? "active" : ""}`}
            onClick={() => setTab("health")}
          >
            <Activity size={15} /> Host Checks
          </button>
          <button
            className={`tab-btn ${tab === "logs" ? "active" : ""}`}
            onClick={() => setTab("logs")}
          >
            <FileText size={15} /> Machine Logs
          </button>
          <button
            className={`tab-btn ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            <ShieldCheck size={15} /> Audit Trail ({audit.length})
          </button>
          <button
            className={`tab-btn ${tab === "display" ? "active" : ""}`}
            onClick={() => setTab("display")}
          >
            <Monitor size={15} /> Display Details
          </button>
        </div>

        {tab === "health" && (
          <div className="stack" style={{ gap: 12 }}>
            {(diagnostics?.checks ?? []).map((chk) => (
              <div key={chk.id} className="card" style={{ padding: "16px 18px" }}>
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <div className="row" style={{ gap: 10 }}>
                    <span className={`dot ${chk.severity}`} />
                    <strong style={{ fontSize: 14.5 }}>{chk.title}</strong>
                  </div>
                  <span
                    className={`badge ${
                      chk.severity === "pass"
                        ? "badge-running"
                        : chk.severity === "warn"
                        ? "badge-warn"
                        : "badge-danger"
                    }`}
                  >
                    {chk.severity === "pass"
                      ? "Ready"
                      : chk.severity === "warn"
                      ? "Optional / Note"
                      : "Action Needed"}
                  </span>
                </div>
                <div style={{ marginTop: 8, fontSize: 13, color: "var(--text-secondary)" }}>
                  {chk.detail}
                </div>
                {chk.remediation && (
                  <div
                    className="mono"
                    style={{
                      marginTop: 10,
                      fontSize: 12,
                      padding: "9px 12px",
                      background: "var(--bg-input)",
                      borderRadius: "var(--radius-sm)",
                      border: "1px solid var(--border-subtle)",
                      color: "var(--accent)",
                    }}
                  >
                    Tip: {chk.remediation}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {tab === "logs" && (
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Live QEMU & QMP Console Output</h2>
                <p className="card-desc">Useful if a machine fails to boot or needs debugging</p>
              </div>
              <select
                className="select"
                style={{ width: 220 }}
                value={logVmId}
                onChange={(e) => setLogVmId(e.target.value)}
              >
                {vms.map((v) => (
                  <option key={v.config.id} value={v.config.id}>
                    {v.config.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="log-terminal">
              {vmLogs.length === 0
                ? "No logs recorded for this machine during the current session."
                : vmLogs.map((l) => `[${l.timestamp}] [${l.stream}] ${l.message}`).join("\n")}
            </div>
          </div>
        )}

        {tab === "audit" && (
          <div className="card" style={{ padding: 0 }}>
            <div
              className="card-header"
              style={{
                padding: "16px 20px",
                margin: 0,
                borderBottom: "1px solid var(--border-subtle)",
              }}
            >
              <div>
                <h2 className="card-title">Security Activity Log</h2>
                <p className="card-desc">Tamper-evident SHA-256 hash-chained history of changes</p>
              </div>
              {chainValid !== null && (
                <span className={`badge ${chainValid ? "badge-running" : "badge-danger"}`}>
                  {chainValid ? <ShieldCheck size={13} /> : <ShieldX size={13} />}
                  {chainValid ? "Integrity Verified" : "Integrity Warning"}
                </span>
              )}
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Action</th>
                    <th>Status</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.length === 0 ? (
                    <tr>
                      <td colSpan={4} style={{ textAlign: "center", color: "var(--text-secondary)" }}>
                        No actions logged yet.
                      </td>
                    </tr>
                  ) : (
                    audit.map((a) => (
                      <tr key={a.id}>
                        <td style={{ fontSize: 12, whiteSpace: "nowrap" }}>
                          {formatTimestamp(a.timestamp)}
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {a.event_type}
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              a.outcome === "success"
                                ? "badge-running"
                                : a.outcome === "denied"
                                ? "badge-warn"
                                : "badge-danger"
                            }`}
                          >
                            {a.outcome}
                          </span>
                        </td>
                        <td style={{ fontSize: 13 }}>{a.summary}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "display" && displayEval && (
          <div className="card stack">
            <div>
              <h2 className="card-title">How IronBox Renders Guest Displays</h2>
              <p className="card-desc">{displayEval.primary_transport}</p>
            </div>
            <p style={{ margin: 0, fontSize: 13, color: "var(--text-secondary)" }}>
              {displayEval.native_vs_scaled_explanation}
            </p>
            <div className="banner banner-warn">
              <div style={{ fontSize: 12.5 }}>{displayEval.gpu_3d_honesty_statement}</div>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Display Method</th>
                    <th>Windows Support</th>
                    <th>Auto-Resize</th>
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {displayEval.options.map((opt) => (
                    <tr key={opt.name}>
                      <td style={{ fontWeight: 600 }}>{opt.name}</td>
                      <td style={{ fontSize: 12.5 }}>{opt.windows_host_status}</td>
                      <td style={{ fontSize: 12.5 }}>{opt.auto_resize}</td>
                      <td style={{ fontSize: 12.5, color: "var(--accent)" }}>{opt.verdict}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
