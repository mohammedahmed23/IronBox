import type { VmState } from "../api/types";

export function StatusBadge({ state }: { state: VmState }) {
  const map: Record<VmState, { cls: string; dot: string; label: string }> = {
    running: { cls: "badge-running", dot: "running-pulse", label: "Running" },
    starting: { cls: "badge-info", dot: "pass", label: "Starting..." },
    stopping: { cls: "badge-warn", dot: "warn", label: "Shutting down" },
    paused: { cls: "badge-warn", dot: "warn", label: "Paused" },
    stopped: { cls: "badge-stopped", dot: "stopped", label: "Powered Off" },
    error: { cls: "badge-danger", dot: "fail", label: "Needs Attention" },
  };
  const info = map[state] ?? map.stopped;
  return (
    <span className={`badge ${info.cls}`}>
      <span className={`dot ${info.dot}`} style={{ width: 6, height: 6 }} />
      {info.label}
    </span>
  );
}
