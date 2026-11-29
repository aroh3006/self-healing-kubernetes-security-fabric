import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App from "../App";
import { HEALTH, mockApi } from "./helpers";

vi.mock("cytoscape", () => ({ default: vi.fn(() => ({ on: vi.fn(), destroy: vi.fn(), batch: (f: () => void) => f(), nodes: () => ({ forEach: vi.fn() }), edges: () => ({ forEach: vi.fn() }), elements: () => ({ removeClass: vi.fn() }) })) }));

function go(path: string) {
  window.history.pushState({}, "", path);
  return render(<App />);
}

const SCENARIOS = [{ id: "compromised-workload", title: "Compromised workload", description: "d", initial_state: "x", expected_detection: ["SHF-003"], expected_blast_radius: "b",
  expected_response: "r", expected_recovery: "rec", expected_final_state: "f", autonomous: true, phases: [] }];

const EVAL = {
  seed: 11, caveats: ["Rules and scenarios were written together. The detection rates are not independent evidence.", "The benign generator is ours."],
  detection: [{ scenario: "compromised-workload", trials: 30, detected: 30, rate: 1, latency_ms_p50: 0.04, latency_ms_p95: 0.09 }],
  evasion: [
    { name: "token_via_proc_environ", evaded_intended_rule: true, detected_by_any_rule: false, rules_that_fired: [], why_it_evades: "path not on the list" },
    { name: "renamed_miner_on_443", evaded_intended_rule: true, detected_by_any_rule: true, rules_that_fired: ["SHF-005"], why_it_evades: "renamed" },
  ],
  benign: { events: 3000, false_positives: 0, rate: 0, by_rule: {} },
  hard_negatives: { events: 4, flagged: 4, rate: 1, note: "These are legitimate actions. Every flag is a real false positive." },
};

const SPREAD = { source: "pod:x", source_label: "test-runner-1", trials: 400, seed: 7, horizon_seconds: 900,
  no_defence: { mean_assets_lost: 14, mean_loss: 9.6, probability_critical_asset: 1, median_seconds_to_critical: 8.8 },
  with_response: [{ limit_seconds: 5, mean_assets_lost: 2, mean_loss: 0.4, probability_critical_asset: 0.24, median_seconds_to_critical: 4.1, loss_avoided_fraction: 0.95 }],
  critical_curve: [{ t: 75, probability_critical_asset: 1 }], assumptions: { note: "Edge probabilities and hop times are assumptions, not measurements." } };

describe("detection evaluation panel", () => {
  it("shows the caveats before any numbers and labels evasion honestly", async () => {
    const m = mockApi({ "/health": HEALTH, "/simulations/scenarios": SCENARIOS, "/simulations/runs": [], "/simulations/evaluation": EVAL, "/workloads": [] });
    go("/simulator");
    await userEvent.click(await screen.findByRole("button", { name: "Run evaluation" }));
    const note = await screen.findByRole("note");
    expect(within(note).getByText(/not independent evidence/)).toBeInTheDocument();
    expect(screen.getByText("30/30")).toBeInTheDocument();
    expect(screen.getByText("not detected")).toBeInTheDocument();
    expect(screen.getByText("caught by SHF-005")).toBeInTheDocument();
    expect(screen.getByText(/0 false positives in 3000 events/)).toBeInTheDocument();
    expect(screen.getByText(/4 of 4 flagged/)).toBeInTheDocument();
    expect(m.calls.find((c) => c.method === "POST" && c.path === "/simulations/evaluation")?.body).toEqual({ trials: 30, benign: 3000 });
  });

  it("shows the API error when the evaluation is refused", async () => {
    mockApi({ "/health": HEALTH, "/simulations/scenarios": SCENARIOS, "/simulations/runs": [], "/workloads": [],
      "/simulations/evaluation": (_u: string, init?: RequestInit) => init?.method === "POST" ? new Response(JSON.stringify({ detail: "evaluation only runs in simulation mode" }), { status: 403 }) : null });
    go("/simulator");
    await userEvent.click(await screen.findByRole("button", { name: "Run evaluation" }));
    expect(await screen.findByText(/only runs in simulation mode/)).toBeInTheDocument();
  });
});

describe("spread panel", () => {
  it("sends the chosen pod and response times and shows loss avoided", async () => {
    const m = mockApi({ "/health": HEALTH, "/simulations/scenarios": SCENARIOS, "/simulations/runs": [], "/simulations/evaluation": null,
      "/workloads": [{ namespace: "staging", name: "test-runner-1" }], "/spread/simulate": SPREAD });
    go("/simulator");
    const select = await screen.findByLabelText("Compromised pod");
    await waitFor(() => expect(within(select).getByText("staging/test-runner-1")).toBeInTheDocument());
    await userEvent.selectOptions(select, "staging/test-runner-1");
    await userEvent.clear(screen.getByLabelText("Response times"));
    await userEvent.type(screen.getByLabelText("Response times"), "5,30");
    await userEvent.click(screen.getByRole("button", { name: "Simulate spread" }));
    expect(await screen.findByText("95%")).toBeInTheDocument();
    expect(screen.getByText(/not measurements/)).toBeInTheDocument();
    const body = m.calls.find((c) => c.path === "/spread/simulate")?.body;
    expect(body.target).toEqual({ kind: "pod", namespace: "staging", pod: "test-runner-1" });
    expect(body.response_times).toEqual([5, 30]);
  });
});

describe("learner panel", () => {
  const REPORT = { mean_learned: 1.41, mean_static: 1.39, caveat: "Reward is defined by this repository's own scoring model.",
    rules: [{ context: "shell", learned_choice: "replace_workload", static_choice: "replace_workload", learned_reward: 1.5, static_reward: 1.5 }] };

  it("starts untrained and states it never acts on its own", async () => {
    mockApi({ "/health": HEALTH, "/playbooks": [], "/responses": [], "/learner": { episodes: 0, report: null, q: {} } });
    go("/response");
    expect(await screen.findByText("Not trained")).toBeInTheDocument();
    expect(screen.getByText(/never acts on its own/)).toBeInTheDocument();
  });

  it("trains and shows learned against static rewards with the caveat", async () => {
    let trained = false;
    const m = mockApi({ "/health": HEALTH, "/playbooks": [], "/responses": [],
      "/learner/train": () => { trained = true; return REPORT; },
      "/learner": () => (trained ? { episodes: 300, report: REPORT, q: {} } : { episodes: 0, report: null, q: {} }) });
    go("/response");
    await userEvent.click(await screen.findByRole("button", { name: "Train" }));
    expect(await screen.findByText(/own scoring model/)).toBeInTheDocument();
    expect(screen.getByText("1.41")).toBeInTheDocument();
    expect(m.calls.find((c) => c.path === "/learner/train")?.body).toMatchObject({ episodes: 300 });
  });
});

describe("incident decision details", () => {
  const INC = { incident_id: "inc-1", workload: "production/payment-api-x", severity: "high", status: "resolved", root_cause_rule: "Shell", root_cause: "r", rules: ["SHF-003"], mitre: "T", detected_at: "2026-01-01T10:00:00Z",
    created_at: "2026-01-01T10:00:00Z", mttd_s: 0.1, mttr_s: 0.2, timeline: [], affected_resources: [], responses: [], recoveries: [],
    blast_radius: { source: "p", counts: { workloads: 1, namespaces: 1, critical_assets: 1, paths: 1 }, risk: { score: 70, band: "high", components: [] },
      probabilistic: { expected_loss: 6.2, loss_fraction: 0.48, max_critical_probability: 0.9 } },
    decision: { level: "recover", explanation: ["e"], learner_advice: { playbook: "replace_workload" },
      alternatives: [{ playbook: "replace_workload", prior_effectiveness: 0.9, effectiveness: 0.95, measured: { containment_gain: 1, persistence_removal: 1, downtime_cost: 0 }, disruption: 0.1, utility: 0.9, outcome: "selected" },
        { playbook: "rotate_credentials", effectiveness: 0.6, measured: null, disruption: 0.2, utility: 0.4, outcome: "rejected" }] } };

  it("shows simulated scores, the probabilistic view and advisory learner output", async () => {
    mockApi({ "/health": HEALTH, "/incidents/inc-1": INC, "/incidents": [INC] });
    go("/incidents");
    await userEvent.click(await screen.findByRole("button", { name: /payment-api-x/ }));
    expect(await screen.findByText(/expected loss 6.2/)).toBeInTheDocument();
    expect(screen.getByText(/Learner advice \(advisory only\)/)).toBeInTheDocument();
    expect(screen.getByText("Simulated gain")).toBeInTheDocument();
    expect(screen.getAllByText("n/a").length).toBeGreaterThan(0);
  });
});
