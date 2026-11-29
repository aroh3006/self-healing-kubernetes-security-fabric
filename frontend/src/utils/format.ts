export const SEVERITY_ORDER = ["critical", "high", "medium", "low"] as const;

export const SEV_COLOR: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
};

export function timeShort(ts?: string | null): string {
  if (!ts) return "n/a";
  const d = new Date(ts);
  if (isNaN(d.getTime())) return ts;
  return d.toLocaleTimeString([], { hour12: false });
}

export function dateTime(ts?: string | null): string {
  if (!ts) return "n/a";
  const d = new Date(ts);
  return isNaN(d.getTime()) ? ts : d.toLocaleString([], { hour12: false });
}

export function seconds(v?: number | null): string {
  if (v === null || v === undefined) return "n/a";
  if (v < 1) return `${(v * 1000).toFixed(0)} ms`;
  return `${v.toFixed(2)} s`;
}

export function ms(v?: number | null): string {
  if (v === null || v === undefined) return "n/a";
  return v >= 1000 ? `${(v / 1000).toFixed(2)} s` : `${v.toFixed(1)} ms`;
}

export function pct(v?: number | null): string {
  return v === null || v === undefined ? "n/a" : `${Math.round(v * 100)}%`;
}

export function riskColor(score: number): string {
  if (score >= 75) return SEV_COLOR.critical;
  if (score >= 50) return SEV_COLOR.high;
  if (score >= 25) return SEV_COLOR.medium;
  return SEV_COLOR.low;
}

export const STATUS_COLOR: Record<string, string> = {
  succeeded: "text-emerald-300 border-emerald-800 bg-emerald-900/30",
  resolved: "text-emerald-300 border-emerald-800 bg-emerald-900/30",
  contained: "text-cyan-300 border-cyan-800 bg-cyan-900/30",
  alerted: "text-amber-300 border-amber-800 bg-amber-900/30",
  open: "text-amber-300 border-amber-800 bg-amber-900/30",
  running: "text-sky-300 border-sky-800 bg-sky-900/30",
  failed: "text-red-300 border-red-800 bg-red-900/30",
  blocked: "text-red-300 border-red-800 bg-red-900/30",
  rolled_back: "text-orange-300 border-orange-800 bg-orange-900/30",
  response_failed: "text-red-300 border-red-800 bg-red-900/30",
};
