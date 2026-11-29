import { useState } from "react";
import { Async, Card, EmptyState, ErrorState, PageHeader, StatusPill, Timeline } from "../components/ui";
import { EvaluationPanel, SpreadPanel } from "../components/ResearchPanels";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";

const PHASES = ["Detection", "Analysis", "Containment", "Recovery", "Validation"];

export function PhaseStepper({ phases, running }: { phases: { phase: string; ok: boolean; checks: number }[]; running: boolean }) {
  return (
    <ol className="flex flex-wrap items-center gap-2" aria-label="Pipeline phases">
      {PHASES.map((p, i) => {
        const r = phases.find((x) => x.phase === p);
        const tone = running ? "border-sky-700 text-sky-300 animate-pulse" : !r ? "border-ink-700 text-slate-600" : r.ok ? "border-emerald-700 bg-emerald-900/20 text-emerald-300" : "border-red-700 bg-red-900/20 text-red-300";
        return (
          <li key={p} className="flex items-center gap-2">
            <span className={`rounded border px-3 py-1.5 text-xs font-semibold ${tone}`}>{p}{r && !running && <span className="ml-1.5 text-[10px] opacity-80">{r.checks} checks</span>}</span>
            {i < PHASES.length - 1 && <span className="text-slate-600">&gt;</span>}
          </li>
        );
      })}
    </ol>
  );
}

export default function AttackSimulator() {
  const cat = useApi(() => api.get("/simulations/scenarios"), []);
  const history = useApi(() => api.get("/simulations/runs"), [], ["reset"]);
  const [sel, setSel] = useState<string>("compromised-workload");
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<Error | null>(null);

  const run = async () => {
    setRunning(true); setError(null); setResult(null);
    try { setResult(await api.post("/simulations/run", { scenario_id: sel })); history.reload(); } catch (e: any) { setError(e); } finally { setRunning(false); }
  };

  return (
    <>
      <PageHeader title="Attack Simulator" subtitle="Safe, synthetic scenarios. They change the in-memory cluster and send structured events through the same pipeline as real sensor data. Running one resets the simulation first." />
      <div className="grid gap-5 xl:grid-cols-[360px_1fr]">
        <Card title="Scenarios" className="h-fit">
          <Async state={cat}>
            {(items: any[]) => (
              <ul className="space-y-1.5">
                {items.map((s) => (
                  <li key={s.id}>
                    <button onClick={() => setSel(s.id)} aria-pressed={sel === s.id} className={`w-full rounded border px-3 py-2 text-left ${sel === s.id ? "border-accent-dim bg-ink-700" : "border-ink-700 hover:bg-ink-700/60"}`}>
                      <div className="text-sm font-medium text-slate-200">{s.title}</div>
                      <div className="text-[11px] text-slate-500">{s.description}</div>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Async>
        </Card>
        <div className="space-y-4">
          <Async state={cat}>
            {(items: any[]) => {
              const s = items.find((x) => x.id === sel);
              if (!s) return null;
              return (
                <Card title={s.title} right={<button className="btn btn-primary" onClick={run} disabled={running}>{running ? "Running" : "Run scenario"}</button>}>
                  <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-2">
                    {[["Initial state", s.initial_state], ["Expected detection", s.expected_detection.join(", ")], ["Expected blast radius", s.expected_blast_radius], ["Expected response", s.expected_response], ["Expected recovery", s.expected_recovery], ["Expected final state", s.expected_final_state], ["Autonomy", s.autonomous ? "on" : "off (human approval path)"]].map(([k, v]) => (
                      <div key={k} className="flex gap-2"><dt className="w-36 shrink-0 text-slate-500">{k}</dt><dd className="text-slate-300">{v}</dd></div>
                    ))}
                  </dl>
                </Card>
              );
            }}
          </Async>
          <PhaseStepper phases={result?.phases ?? []} running={running} />
          {error && <ErrorState error={error} />}
          {!result && !running && !error && <EmptyState title="No run yet" hint="Choose a scenario and press Run scenario." />}
          {result && (
            <>
              <Card title="Result" right={<StatusPill status={result.passed ? "succeeded" : "failed"} />}>
                <div className="mb-3 text-xs text-slate-500">{result.checks.filter((c: any) => c.ok).length}/{result.checks.length} expectations met in {result.duration_ms} ms. Each check compares an expectation with the actual platform state.</div>
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[520px] text-sm">
                    <thead><tr><th className="th">Check</th><th className="th">Expected</th><th className="th">Actual</th><th className="th"></th></tr></thead>
                    <tbody className="divide-y divide-ink-700/60">
                      {result.checks.map((c: any, i: number) => (
                        <tr key={i}><td className="td text-xs">{c.name}</td><td className="td font-mono text-[11px]">{JSON.stringify(c.expected)}</td><td className="td font-mono text-[11px]">{JSON.stringify(c.actual)}</td><td className={`td text-xs font-semibold ${c.ok ? "text-emerald-400" : "text-red-400"}`}>{c.ok ? "PASS" : "FAIL"}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
              <Card title="Incident timeline">{result.timeline.length ? <Timeline items={result.timeline} /> : <EmptyState title="No timeline" />}</Card>
            </>
          )}
          <EvaluationPanel />
          <SpreadPanel />
          <Card title="Recent runs">
            <Async state={history}>
              {(h: any[]) => h.length === 0 ? <EmptyState title="No runs this session" /> : (
                <ul className="space-y-1 text-xs">{h.map((r, i) => <li key={i} className="flex items-center gap-2"><StatusPill status={r.passed ? "succeeded" : "failed"} /><span className="font-mono">{r.scenario}</span><span className="text-slate-500">{r.duration_ms} ms</span></li>)}</ul>
              )}
            </Async>
          </Card>
        </div>
      </div>
    </>
  );
}
