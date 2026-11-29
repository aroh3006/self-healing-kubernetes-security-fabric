import { useState } from "react";
import { useCluster } from "../App";
import { Async, Card, EmptyState, ErrorState, PageHeader, StatusPill } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api, ApiError } from "../services/api";

function Delta({ label, before, after }: { label: string; before: any; after: any }) {
  const better = typeof before === "number" && typeof after === "number" ? after < before : false;
  const worse = typeof before === "number" && typeof after === "number" ? after > before : false;
  return (
    <tr>
      <td className="td text-slate-400">{label}</td><td className="td tabular-nums">{String(before)}</td>
      <td className={`td tabular-nums ${better ? "text-emerald-400" : worse ? "text-red-400" : ""}`}>{String(after)}</td>
    </tr>
  );
}

export default function DigitalTwin() {
  const { clusterId } = useCluster();
  const samples = useApi(() => api.get(`/digital-twin/samples?cluster_id=${clusterId}`), [clusterId], ["reset"]);
  const [custom, setCustom] = useState("");
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const [title, setTitle] = useState("");

  const run = async (t: string, changes: any, source: any) => {
    setBusy(true); setError(null); setTitle(t);
    try { setResult(await api.post("/digital-twin/evaluate", { cluster_id: clusterId, changes, source })); } catch (e: any) { setError(e); } finally { setBusy(false); }
  };
  const runCustom = () => {
    try { const o = JSON.parse(custom); run("Custom proposal", Array.isArray(o) ? o : o.changes, o.source ?? null); }
    catch { setError(new ApiError(0, "json", "Custom proposal is not valid JSON")); }
  };
  const b = result?.before, a = result?.after, e = result?.effectiveness?.blast;
  return (
    <>
      <PageHeader title="Digital Twin" subtitle="Apply a proposed defense to a copy of the cluster and compare. The live cluster is never touched. The twin models the in-memory cluster only." />
      <div className="grid gap-5 xl:grid-cols-[380px_1fr]">
        <div className="space-y-4">
          <Card title="Proposals">
            <Async state={samples}>
              {(s: any[]) => (
                <ul className="space-y-2">{s.map((x) => <li key={x.title}><button className="btn w-full justify-start text-left" disabled={busy} onClick={() => run(x.title, x.changes, x.source)}>{x.title}</button></li>)}</ul>
              )}
            </Async>
          </Card>
          <Card title="Custom changes (JSON)">
            <textarea aria-label="Custom changes" className="input h-32 w-full font-mono text-[11px]" placeholder='{"changes":[{"type":"isolate_namespace","namespace":"staging"}],"source":{"kind":"pod","namespace":"staging","pod":"..."}}' value={custom} onChange={(ev) => setCustom(ev.target.value)} />
            <button className="btn btn-primary mt-2" disabled={busy || !custom} onClick={runCustom}>Evaluate</button>
          </Card>
        </div>
        <div>
          {error && <ErrorState error={error} />}
          {!result && !error && <EmptyState title="Pick a proposal to simulate" hint="Try the blunt deny-all proposal first. The twin should flag the broken dependency." />}
          {result && (
            <div className="space-y-4">
              <Card title={title} right={<StatusPill status={result.safe ? "succeeded" : "failed"} />}>
                <div className="text-lg font-semibold text-slate-100">Verdict: {result.verdict.replace(/_/g, " ")}</div>
                {result.conflicts.map((c: any, i: number) => <div key={i} className="mt-2 rounded border border-red-900 bg-red-950/40 p-2 text-sm text-red-200">{c.detail}</div>)}
                {result.errors.map((c: any, i: number) => <div key={i} className="mt-2 text-sm text-amber-300">{c.error}</div>)}
                <ul className="mt-2 list-disc pl-5 text-xs text-slate-400">{result.applied.map((x: string, i: number) => <li key={i}>{x}</li>)}</ul>
              </Card>
              <Card title="Before and after">
                <table className="w-full text-sm">
                  <thead><tr><th className="th">Metric</th><th className="th">Before</th><th className="th">After</th></tr></thead>
                  <tbody className="divide-y divide-ink-700/60">
                    <Delta label="Declared dependencies available" before={`${b.dependencies_ok}/${b.dependencies_total}`} after={`${a.dependencies_ok}/${a.dependencies_total}`} />
                    <Delta label="Cluster lateral exposure" before={b.lateral_exposure_total} after={a.lateral_exposure_total} />
                    <Delta label="Privileged pods" before={b.privileged_pods} after={a.privileged_pods} />
                    <Delta label="Deployments that admission would reject" before={b.would_reject.length} after={a.would_reject.length} />
                    {e && <>
                      <Delta label="Blast radius risk score" before={e.risk_before} after={e.risk_after} />
                      <Delta label="Reachable workloads" before={e.workloads_before} after={e.workloads_after} />
                      <Delta label="Critical assets at risk" before={e.critical_before} after={e.critical_after} />
                      <Delta label="Attack paths" before={e.paths_before} after={e.paths_after} />
                    </>}
                  </tbody>
                </table>
              </Card>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
