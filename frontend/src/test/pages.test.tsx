import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { HEALTH, METRICS, mockApi } from "./helpers";

const cyInstance = { on: vi.fn(), destroy: vi.fn(), batch: (f: () => void) => f(), nodes: () => ({ forEach: vi.fn() }), edges: () => ({ forEach: vi.fn() }),
  elements: () => ({ removeClass: vi.fn() }) };
const cytoscapeMock = vi.fn(() => cyInstance);
vi.mock("cytoscape", () => ({ default: (...a: any[]) => (cytoscapeMock as any)(...a) }));

function go(path: string) {
  window.history.pushState({}, "", path);
  return render(<App />);
}

const SCENARIOS = [{ id: "compromised-workload", title: "Compromised workload", description: "d", initial_state: "drifted", expected_detection: ["SHF-003"],
  expected_blast_radius: "wide", expected_response: "recover", expected_recovery: "rebuilt", expected_final_state: "clean", autonomous: true, phases: [] }];

const RUN = { scenario: "compromised-workload", passed: true, duration_ms: 47.1,
  checks: [{ name: "detection rules fired", expected: ["SHF-003"], actual: ["SHF-003"], ok: true }, { name: "final state: no compromised pod", expected: true, actual: true, ok: true }],
  phases: [{ phase: "Detection", ok: true, checks: 1 }, { phase: "Analysis", ok: true, checks: 1 }, { phase: "Containment", ok: true, checks: 2 }, { phase: "Recovery", ok: true, checks: 1 }, { phase: "Validation", ok: true, checks: 3 }],
  timeline: [{ ts: "2026-01-01T10:00:00Z", phase: "detect", message: "Unexpected shell activity" }] };

describe("attack simulator", () => {
  it("runs a scenario and shows the phases and checks returned by the backend", async () => {
    const m = mockApi({ "/health": HEALTH, "/simulations/scenarios": SCENARIOS, "/simulations/runs": [], "/simulations/run": RUN });
    go("/simulator");
    await userEvent.click(await screen.findByRole("button", { name: "Run scenario" }));
    expect(await screen.findByText("2/2 expectations met", { exact: false })).toBeInTheDocument();
    const phases = within(screen.getByLabelText("Pipeline phases"));
    for (const p of ["Detection", "Analysis", "Containment", "Recovery", "Validation"]) expect(phases.getByText(p, { exact: false })).toBeInTheDocument();
    expect(screen.getByText("Unexpected shell activity")).toBeInTheDocument();
    expect(m.calls.find((c) => c.path === "/simulations/run")?.body).toEqual({ scenario_id: "compromised-workload" });
  });

  it("surfaces a failed run honestly", async () => {
    mockApi({ "/health": HEALTH, "/simulations/scenarios": SCENARIOS, "/simulations/runs": [],
      "/simulations/run": { ...RUN, passed: false, checks: [{ name: "recovery", expected: true, actual: false, ok: false }], phases: [{ phase: "Recovery", ok: false, checks: 1 }] } });
    go("/simulator");
    await userEvent.click(await screen.findByRole("button", { name: "Run scenario" }));
    expect(await screen.findByText("FAIL")).toBeInTheDocument();
    expect(screen.getByText("0/1 expectations met", { exact: false })).toBeInTheDocument();
  });

  it("shows an error when the run request fails", async () => {
    mockApi({ "/health": HEALTH, "/simulations/scenarios": SCENARIOS, "/simulations/runs": [],
      "/simulations/run": new Response(JSON.stringify({ error: { code: "forbidden", message: "scenarios only run in simulation mode" } }), { status: 403 }) });
    go("/simulator");
    await userEvent.click(await screen.findByRole("button", { name: "Run scenario" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("simulation mode");
  });
});

const INC = { incident_id: "inc-1", cluster_id: "cluster-01", workload: "production/payment-api-x", severity: "high", status: "resolved", root_cause_rule: "Unexpected shell activity",
  root_cause: "shell started", rules: ["SHF-003"], mitre: "T1059.004", detected_at: "2026-01-01T10:00:00Z", created_at: "2026-01-01T10:00:00Z", mttd_s: 0.003, mttr_s: 0.05,
  timeline: [{ ts: "2026-01-01T10:00:00Z", phase: "detect", message: "detected" }, { ts: "2026-01-01T10:00:01Z", phase: "resolved", message: "incident resolved and verified" }],
  affected_resources: ["postgres-1"], recommendation_ids: [],
  blast_radius: { source: "pod:x", counts: { workloads: 4, namespaces: 2, critical_assets: 3, paths: 3 }, risk: { score: 71.2, band: "high", components: [{ name: "severity", value: 0.75, weight: 0.25, contribution: 18.8, reason: "detection severity is high" }] } },
  decision: { level: "recover", explanation: ["threat score 0.82"], alternatives: [{ playbook: "replace_workload", effectiveness: 0.9, disruption: 0.3, utility: 0.78, outcome: "selected" }] },
  responses: [{ response_id: "rsp-1", playbook: "replace_workload", state: "succeeded", duration_ms: 1.2, simulated: true }],
  recoveries: [{ recovery_id: "rec-1", state: "succeeded", new_pod: "payment-api-new", duration_ms: 1.1 }] };

describe("incidents", () => {
  it("shows incident detail with decision reasoning and response", async () => {
    mockApi({ "/health": HEALTH, "/incidents/inc-1": INC, "/incidents": [INC] });
    go("/incidents");
    await userEvent.click(await screen.findByRole("button", { name: /production\/payment-api-x/ }));
    expect(await screen.findByText("Root cause")).toBeInTheDocument();
    expect(screen.getByText("Why this response")).toBeInTheDocument();
    expect(screen.getByText("threat score 0.82")).toBeInTheDocument();
    expect(screen.getByText("incident resolved and verified")).toBeInTheDocument();
    expect(screen.getByText(/recovery to payment-api-new/)).toBeInTheDocument();
  });

  it("shows an empty state with no incidents", async () => {
    mockApi({ "/health": HEALTH, "/incidents": [] });
    go("/incidents");
    expect(await screen.findByText("No incidents")).toBeInTheDocument();
  });
});

describe("recovery center", () => {
  const REC = { recovery_id: "rec-1", target: "production/payment-api-x", state: "succeeded", new_pod: "payment-api-new", trusted_image: "registry.internal.example/payment-api:1.0.0",
    trusted_digest: "sha256:" + "a".repeat(64), duration_ms: 1.4, checkpoints: ["assessed", "verified"], mode: "simulation", rolled_back: false, failure: null,
    steps: ["assess", "containment", "credential_remediation", "trusted_config_verification", "fresh_workload_creation", "health_validation", "network_policy_restoration", "traffic_restoration", "recovery_verification"].map((name) => ({ name, status: "ok", duration_ms: 0.1, detail: "" })),
    verification: { checks: [{ name: "replacement_healthy", ok: true }] } };

  it("shows lifecycle progress, trusted image and final status", async () => {
    mockApi({ "/health": HEALTH, "/recovery/trusted-specs": [], "/recovery": [REC] });
    go("/recovery");
    const progress = await screen.findByLabelText("Recovery progress");
    expect(within(progress).getAllByRole("listitem")).toHaveLength(9);
    expect(screen.getByText("registry.internal.example/payment-api:1.0.0")).toBeInTheDocument();
    expect(screen.getByText("replacement_healthy")).toBeInTheDocument();
    expect(screen.getAllByText("succeeded").length).toBeGreaterThan(0);
  });

  it("shows where a failed recovery stopped", async () => {
    const failed = { ...REC, state: "rolled_back", rolled_back: true, failure: { step: "health_validation", reason: "replacement workload unhealthy" },
      steps: REC.steps.slice(0, 5).concat([{ name: "health_validation", status: "failed", duration_ms: 0.1, detail: "bad" }]), verification: null };
    mockApi({ "/health": HEALTH, "/recovery/trusted-specs": [], "/recovery": [failed] });
    go("/recovery");
    expect(await screen.findByText(/Failed at health_validation/)).toBeInTheDocument();
    expect(screen.getByText(/Rolled back to the contained state/)).toBeInTheDocument();
  });
});

describe("attack graph", () => {
  it("builds a cytoscape graph from API data and lists attack paths", async () => {
    const graph = { nodes: [{ data: { id: "a", label: "a", type: "pod" } }, { data: { id: "b", label: "b", type: "secret" } }], edges: [{ data: { id: "e1", source: "a", target: "b", rel: "uses", attack: true } }],
      stats: { nodes: 2, edges: 1 }, blast_radius: { source: "a", source_label: "payment-api", risk: { score: 60, band: "high", components: [] }, counts: { workloads: 1, namespaces: 1, critical_assets: 1, secrets: 1 },
        attack_paths: [{ labels: ["payment-api", "stripe-key"], cost: 0.3, nodes: ["a", "b"] }] } };
    mockApi({ "/health": HEALTH, "/incidents": [], "/attack-graph": graph });
    go("/graph");
    expect(await screen.findByTestId("graph-canvas")).toBeInTheDocument();
    await waitFor(() => expect(cytoscapeMock).toHaveBeenCalled());
    const cfg = (cytoscapeMock.mock.calls[0] as any[])[0];
    expect(cfg.elements).toHaveLength(3);
    expect(await screen.findByText("payment-api > stripe-key", { exact: false })).toBeInTheDocument();
    expect(screen.getByLabelText("Resource filter")).toBeInTheDocument();
  });
});

describe("security policies and twin", () => {
  it("shows twin validation on recommendations and applies in simulation", async () => {
    const rec = { id: "rec-1", title: "Block privileged containers at admission", kind: "admission", status: "validated", explanation: "why", expected_benefit: "benefit", operational_impact: "impact",
      changes: [{ type: "admission_policy" }], exports: { kyverno: "kind: ClusterPolicy" }, validation: { verdict: "safe_and_effective", safe: true, conflicts: [], effectiveness: { lateral_exposure_reduction: 0 }, availability: { dependencies_before: "5/5", dependencies_after: "5/5" } } };
    const m = mockApi({ "/health": HEALTH, "/policies/rbac-findings": [], "/policies": { stored: [], live_admission: [], live_network: [] }, "/policy-recommendations/rec-1/apply": { ...rec, status: "applied" }, "/policy-recommendations": [rec] });
    go("/policies");
    expect(await screen.findByText("Block privileged containers at admission")).toBeInTheDocument();
    expect(screen.getByText("safe and effective")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Apply in simulation" }));
    await waitFor(() => expect(m.calls.some((c) => c.path === "/policy-recommendations/rec-1/apply" && c.method === "POST")).toBe(true));
  });

  it("flags a conflicting proposal in the digital twin", async () => {
    const after = { dependencies_ok: 4, dependencies_total: 5, lateral_exposure_total: 5, privileged_pods: 0, would_reject: [] };
    const before = { ...after, dependencies_ok: 5, lateral_exposure_total: 9 };
    mockApi({ "/health": HEALTH, "/digital-twin/samples": [{ title: "Deny all ingress (blunt)", source: null, changes: [{ type: "network_policy" }] }],
      "/digital-twin/evaluate": { verdict: "conflicts", safe: false, applied: ["x"], errors: [], conflicts: [{ type: "dependency_broken", detail: "production/web-frontend -> production/order-service would stop working" }],
        before, after, effectiveness: { blast: null } } });
    go("/twin");
    await userEvent.click(await screen.findByRole("button", { name: "Deny all ingress (blunt)" }));
    expect(await screen.findByText(/would stop working/)).toBeInTheDocument();
    expect(screen.getByText("Verdict: conflicts")).toBeInTheDocument();
  });
});

describe("audit and integrations", () => {
  it("verifies the hash chain", async () => {
    mockApi({ "/health": HEALTH, "/audit/verify": { valid: false, checked: 4, first_bad_seq: 2, reason: "content hash mismatch" },
      "/audit": { total: 1, records: [{ seq: 1, ts: "2026-01-01T10:00:00Z", actor: "a", action: "detection.create", resource: "r", result: "ok", verification: "" }] } });
    go("/audit");
    await userEvent.click(await screen.findByRole("button", { name: "Verify hash chain" }));
    expect(await screen.findByText(/Chain broken at record 2/)).toBeInTheDocument();
  });

  it("labels each integration with its honest status", async () => {
    mockApi({ "/health": HEALTH, "/secrets/providers": [{ name: "hashicorp-vault", mode: "real", status: "planned" }],
      "/capabilities": { integrations: [{ name: "Falco JSON parser", kind: "sensor", status: "implemented_tested", notes: "fixtures" }, { name: "eBPF sensor", kind: "sensor", status: "planned", notes: "none" }] } });
    go("/integrations");
    expect(await screen.findByText("Falco JSON parser")).toBeInTheDocument();
    expect(screen.getAllByText("Planned").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Implemented and tested").length).toBeGreaterThan(0);
  });
});

describe("settings", () => {
  it("engages the kill switch through the API", async () => {
    const settings = { mode: "simulation", auth_enabled: false, autonomous_response: true, kill_switch: false, real_remediation_allowed: false, protected_namespaces: ["kube-system"],
      dedupe_window_seconds: 300, correlation_window_seconds: 900, rate_limit_per_minute: 1200 };
    const m = mockApi({ "/health": HEALTH, "/settings/kill-switch": { kill_switch: true }, "/settings": settings, "/detection-rules": [] });
    go("/settings");
    await userEvent.click(await screen.findByRole("button", { name: "Engage" }));
    await waitFor(() => expect(m.calls.find((c) => c.path === "/settings/kill-switch")?.body).toEqual({ engaged: true }));
    expect(await screen.findByText("Kill switch engaged", { selector: "[role=status]" })).toBeInTheDocument();
  });
});
