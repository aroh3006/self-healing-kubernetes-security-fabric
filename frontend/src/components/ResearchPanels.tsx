import { useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useCluster } from "../App";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import { Async, Card, EmptyState, ErrorState, StatusPill, Table } from "./ui";

function Caveats({ items }: { items: string[] }) {
  return (
    <ul role="note" className="mb-3 list-disc rounded border border-amber-800 bg-amber-900/20 p-3 pl-7 text-xs text-amber-200">
      {items.map((c, i) => <li key={i}>{c}</li>)}
    </ul>
  );
}

export function EvaluationPanel() {
  const last = useApi(() => api.get("/simulations/evaluation"), []);
  const [res, setRes] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<Error | null>(null);
  const data = res ?? last.data;
  const run = async () => {
    setBusy(true); setErr(null);
    try { setRes(await api.post("/simulations/evaluation", { trials: 30, benign: 3000 })); } catch (e: any) { setErr(e); } finally { setBusy(false); }
  };
  return (
    <Card title="Detection evaluation" right={<button className="btn btn-primary" onClick={run} disabled={busy}>{busy ? "Running" : "Run evaluation"}</button>}>
      {err && <ErrorState error={err} />}
      {!data && !err && <EmptyState title="No evaluation yet" hint="Runs the rules against scenario trials, evasive variants and benign traffic." />}
      {data && (
        <div className="space-y-4">
          <Caveats items={data.caveats} />
          <div>
            <div className="mb-1 text-[11px] font-semibold uppercase text-slate-500">Scenario detection ({data.detection[0]?.trials} trials each)</div>
            <Table head={["Scenario", "Detected", "Rate", "Latency p50", "Latency p95"]}>
              {data.detection.map((r: any) => (
                <tr key={r.scenario}><td className="td font-mono text-xs">{r.scenario}</td><td className="td">{r.detected}/{r.trials}</td><td className="td">{Math.round(r.rate * 100)}%</td>
                  <td className="td text-xs">{r.latency_ms_p50} ms</td><td className="td text-xs">{r.latency_ms_p95} ms</td></tr>
              ))}
            </Table>
          </div>
          <div>
            <div className="mb-1 text-[11px] font-semibold uppercase text-slate-500">Evasive variants (known gaps)</div>
            <Table head={["Variant", "Intended rule", "Other rule", "Why it evades"]}>
              {data.evasion.map((v: any) => (
                <tr key={v.name}>
                  <td className="td font-mono text-xs">{v.name}</td>
                  <td className="td">{v.evaded_intended_rule ? <StatusPill status="failed" /> : <StatusPill status="succeeded" />}<span className="ml-1 text-[11px] text-slate-500">{v.evaded_intended_rule ? "evaded" : "caught"}</span></td>
                  <td className="td text-xs">{v.detected_by_any_rule ? `caught by ${v.rules_that_fired.join(", ")}` : "not detected"}</td>
                  <td className="td text-xs text-slate-400">{v.why_it_evades}</td>
                </tr>
              ))}
            </Table>
          </div>
          <div className="grid gap-3 text-sm sm:grid-cols-2">
            <div className="rounded border border-ink-700 p-3"><div className="text-[11px] font-semibold uppercase text-slate-500">Benign traffic</div>
              {data.benign.false_positives} false positives in {data.benign.events} events</div>
            <div className="rounded border border-ink-700 p-3"><div className="text-[11px] font-semibold uppercase text-slate-500">Legitimate but unusual actions</div>
              {data.hard_negatives.flagged} of {data.hard_negatives.events} flagged. {data.hard_negatives.note}</div>
          </div>
        </div>
      )}
    </Card>
  );
}

export function SpreadPanel() {
  const { clusterId } = useCluster();
  const pods = useApi(() => api.get(`/workloads?cluster_id=${clusterId}`), [clusterId]);
  const [target, setTarget] = useState("");
  const [times, setTimes] = useState("5,30,120");
  const [res, setRes] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<Error | null>(null);
  const run = async () => {
    const p = (pods.data ?? []).find((x: any) => `${x.namespace}/${x.name}` === target);
    if (!p) return;
    setBusy(true); setErr(null);
    try {
      const rt = times.split(",").map((x) => parseFloat(x.trim())).filter((x) => x > 0);
      setRes(await api.post("/spread/simulate", { cluster_id: clusterId, target: { kind: "pod", namespace: p.namespace, pod: p.name }, trials: 400, response_times: rt }));
    } catch (e: any) { setErr(e); } finally { setBusy(false); }
  };
  return (
    <Card title="Attacker spread (Monte Carlo)">
      <p className="mb-3 text-xs text-slate-500">Many random attacker runs from one compromised pod. Compare how much is lost when the response finishes after N seconds. Edge probabilities and hop times are assumptions.</p>
      <div className="mb-3 flex flex-wrap items-end gap-2 text-xs">
        <label className="flex flex-col gap-1 text-slate-400">Compromised pod
          <select aria-label="Compromised pod" className="input" value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">Select a pod</option>
            {(pods.data ?? []).map((p: any) => <option key={p.namespace + p.name} value={`${p.namespace}/${p.name}`}>{p.namespace}/{p.name}</option>)}
          </select></label>
        <label className="flex flex-col gap-1 text-slate-400">Response completes at (seconds)
          <input aria-label="Response times" className="input w-40" value={times} onChange={(e) => setTimes(e.target.value)} /></label>
        <button className="btn btn-primary" disabled={!target || busy} onClick={run}>{busy ? "Simulating" : "Simulate spread"}</button>
      </div>
      {err && <ErrorState error={err} />}
      {res && !res.source && <ErrorState error={new Error(res.error ?? "source not found")} />}
      {res && res.source && (
        <div className="space-y-4">
          <Table head={["Response completes", "Mean assets lost", "Mean loss", "P(critical asset)", "Median time to critical", "Loss avoided"]}>
            {res.with_response.map((s: any) => (
              <tr key={s.limit_seconds}><td className="td">{s.limit_seconds}s</td><td className="td">{s.mean_assets_lost}</td><td className="td">{s.mean_loss}</td>
                <td className="td">{Math.round(s.probability_critical_asset * 100)}%</td><td className="td">{s.median_seconds_to_critical ?? "n/a"}</td>
                <td className="td text-emerald-400">{Math.round(s.loss_avoided_fraction * 100)}%</td></tr>
            ))}
            <tr className="text-slate-400"><td className="td">No response</td><td className="td">{res.no_defence.mean_assets_lost}</td><td className="td">{res.no_defence.mean_loss}</td>
              <td className="td">{Math.round(res.no_defence.probability_critical_asset * 100)}%</td><td className="td">{res.no_defence.median_seconds_to_critical ?? "n/a"}</td><td className="td">0%</td></tr>
          </Table>
          <div className="h-48">
            <ResponsiveContainer>
              <LineChart data={res.critical_curve}>
                <CartesianGrid stroke="#1f2a4d" vertical={false} />
                <XAxis dataKey="t" stroke="#64748b" fontSize={11} unit="s" />
                <YAxis stroke="#64748b" fontSize={11} domain={[0, 1]} />
                <Tooltip contentStyle={{ background: "#0b1020", border: "1px solid #25325c" }} />
                <Line type="monotone" dataKey="probability_critical_asset" stroke="#ef4444" dot={false} name="P(critical asset by t)" />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <p className="text-[11px] text-slate-500">{res.trials} trials, seed {res.seed}. {res.assumptions.note}</p>
        </div>
      )}
    </Card>
  );
}

export function LearnerPanel() {
  const state = useApi(() => api.get("/learner"), []);
  const [episodes, setEpisodes] = useState(300);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<Error | null>(null);
  const train = async () => {
    setBusy(true); setErr(null);
    try { await api.post("/learner/train", { episodes, seed: 0, eval_per_rule: 10 }); state.reload(); } catch (e: any) { setErr(e); } finally { setBusy(false); }
  };
  return (
    <Card title="Playbook learner (advisory)" right={
      <div className="flex items-center gap-2 text-xs">
        <input aria-label="Episodes" type="number" min={20} max={5000} className="input w-24" value={episodes} onChange={(e) => setEpisodes(Number(e.target.value))} />
        <button className="btn btn-primary" onClick={train} disabled={busy}>{busy ? "Training" : "Train"}</button>
      </div>}>
      {err && <ErrorState error={err} />}
      <Async state={state}>
        {(s: any) => !s.report ? <EmptyState title="Not trained" hint="The learner has no data. It never acts on its own. Its advice is only shown next to decisions." /> : (
          <div className="space-y-3">
            <div className="text-sm text-slate-300">{s.episodes} episodes. Mean reward on unseen targets: learned <b>{s.report.mean_learned}</b> against static prior <b>{s.report.mean_static}</b>.</div>
            <p className="rounded border border-amber-800 bg-amber-900/20 p-2 text-xs text-amber-200">{s.report.caveat}</p>
            <Table head={["Rule context", "Learned choice", "Static choice", "Learned reward", "Static reward"]}>
              {s.report.rules.map((r: any) => (
                <tr key={r.context}><td className="td font-mono text-xs">{r.context}</td><td className="td font-mono text-xs">{r.learned_choice}</td><td className="td font-mono text-xs">{r.static_choice}</td>
                  <td className="td">{r.learned_reward}</td><td className="td">{r.static_reward}</td></tr>
              ))}
            </Table>
          </div>
        )}
      </Async>
    </Card>
  );
}
