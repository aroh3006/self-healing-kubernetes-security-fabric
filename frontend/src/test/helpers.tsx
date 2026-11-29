import { vi } from "vitest";

type Handler = unknown | ((url: string, init?: RequestInit) => unknown);

/** Mocks fetch. Routes are matched by longest path prefix after /api/v1. */
export function mockApi(routes: Record<string, Handler>) {
  const calls: { method: string; path: string; body?: any }[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input).replace("/api/v1", "");
    const path = url.split("?")[0];
    const key = Object.keys(routes).filter((k) => path === k || url.startsWith(k)).sort((a, b) => b.length - a.length)[0];
    calls.push({ method: init?.method ?? "GET", path: url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (!key) return new Response(JSON.stringify({ error: { code: "not_found", message: `no mock for ${url}` } }), { status: 404 });
    const h = routes[key];
    const out = typeof h === "function" ? (h as any)(url, init) : h;
    if (out instanceof Response) return out;
    return new Response(JSON.stringify(out), { status: 200 });
  });
  vi.stubGlobal("fetch", fn);
  return { calls, fn };
}

export const HEALTH = { status: "ok", mode: "simulation", clusters: ["cluster-01", "cluster-02"], kill_switch: false, autonomous_response: true };

export const METRICS = {
  mode: "simulation", events_ingested: 3, detections: 3, detections_by_rule: { "SHF-003": 1, "SHF-004": 1, "SHF-005": 1 },
  detections_by_severity: { critical: 0, high: 2, medium: 1, low: 0 }, false_positives: 0, incidents_total: 1, incidents_open: 0,
  incidents_critical: 0, incidents_resolved: 1, active_threats: 0, quarantined_workloads: 0, recoveries_total: 1, recoveries_succeeded: 1,
  responses_total: 2, response_success_rate: 1, mean_time_to_detect_s: 0.004, mean_time_to_recover_s: 0.02, current_risk_score: 0,
  clusters: { "cluster-01": { cluster_id: "cluster-01", pods: 10, unhealthy_pods: 0, quarantined_pods: 0, privileged_pods: 0 } },
  timing_note: "Timings are wall clock measurements of the in-process simulation.",
};

export const ZERO_METRICS = { ...METRICS, events_ingested: 0, detections: 0, detections_by_rule: {}, detections_by_severity: {}, incidents_total: 0,
  incidents_resolved: 0, recoveries_total: 0, recoveries_succeeded: 0, responses_total: 0, response_success_rate: null, mean_time_to_detect_s: null,
  mean_time_to_recover_s: null };
