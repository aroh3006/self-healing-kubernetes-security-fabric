import { useState } from "react";
import { useCluster } from "../App";
import { Async, Card, EmptyState, PageHeader, StatusPill, Table } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";

function RecCard({ r, onChange }: { r: any; onChange: () => void }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [show, setShow] = useState(false);
  const act = async (path: string, body: unknown = {}) => {
    setBusy(true); setErr(null);
    try { await api.post(path, body); onChange(); } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  const v = r.validation;
  return (
    <div className="rounded-lg border border-ink-700 bg-ink-900 p-4">
      <div className="flex flex-wrap items-center gap-2">
        <StatusPill status={r.status === "validated" ? "contained" : r.status === "applied" ? "succeeded" : r.status === "blocked" ? "failed" : "open"} />
        <span className="text-sm font-semibold text-slate-100">{r.title}</span>
        <span className="rounded border border-ink-600 px-1.5 text-[11px] text-slate-400">{r.kind}</span>
        <span className="ml-auto text-[11px] text-slate-500">{r.status}</span>
      </div>
      <p className="mt-2 text-sm text-slate-300">{r.explanation}</p>
      <div className="mt-3 grid gap-3 text-xs text-slate-400 lg:grid-cols-3">
        <div><div className="font-semibold uppercase text-slate-500">Expected benefit</div>{r.expected_benefit}</div>
        <div><div className="font-semibold uppercase text-slate-500">Operational impact</div>{r.operational_impact}</div>
        <div><div className="font-semibold uppercase text-slate-500">Digital twin validation</div>
          <span className={v.safe ? "text-emerald-400" : "text-red-400"}>{v.verdict.replace(/_/g, " ")}</span>
          {v.effectiveness?.lateral_exposure_reduction > 0 && <div>Lateral exposure down {Math.round(v.effectiveness.lateral_exposure_reduction * 100)}%</div>}
          {v.availability && <div>Dependencies {v.availability.dependencies_before} to {v.availability.dependencies_after}</div>}
          {v.conflicts.map((c: any, i: number) => <div key={i} className="text-red-300">{c.detail}</div>)}
        </div>
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        {r.changes.length > 0 && r.status !== "applied" && <button className="btn btn-primary" disabled={busy || r.status === "blocked"} onClick={() => act(`/policy-recommendations/${r.id}/apply`)}>Apply in simulation</button>}
        {r.status === "applied" && <button className="btn btn-danger" disabled={busy} onClick={() => act(`/policy-recommendations/${r.id}/rollback`)}>Roll back</button>}
        <button className="btn" onClick={() => setShow(!show)}>{show ? "Hide" : "Show"} manifests</button>
      </div>
      {err && <div className="mt-2 text-xs text-red-300">{err}</div>}
      {show && <pre className="mt-3 max-h-72 overflow-auto rounded bg-ink-950 p-3 text-[11px] text-slate-300">{Object.entries(r.exports).map(([k, y]) => `# ${k}\n${y}`).join("\n") || "No manifest for this change."}</pre>}
    </div>
  );
}

export default function SecurityPolicies() {
  const { clusterId } = useCluster();
  const pols = useApi(() => api.get(`/policies?cluster_id=${clusterId}`), [clusterId], ["response", "incident", "reset"]);
  const recs = useApi(() => api.get("/policy-recommendations"), [], ["incident", "reset"]);
  const rbac = useApi(() => api.get(`/policies/rbac-findings?cluster_id=${clusterId}`), [clusterId], ["response", "reset"]);
  const [refreshing, setRefreshing] = useState(false);
  const refresh = async () => { setRefreshing(true); try { await api.post(`/policy-recommendations/refresh?cluster_id=${clusterId}`); recs.reload(); } finally { setRefreshing(false); } };
  const reload = () => { recs.reload(); pols.reload(); rbac.reload(); };
  return (
    <>
      <PageHeader title="Security Policies" subtitle="Recommendations are validated in the digital twin before they can be applied. Real cluster policies are never changed by this service, only exported."
        right={<button className="btn btn-primary" onClick={refresh} disabled={refreshing}>Refresh recommendations</button>} />
      <div className="space-y-5">
        <Card title="Recommendations">
          <Async state={recs}>
            {(items: any[]) => items.length === 0 ? <EmptyState title="No recommendations" hint="Refresh after incidents or review RBAC findings." /> : <div className="space-y-3">{items.map((r) => <RecCard key={r.id} r={r} onChange={reload} />)}</div>}
          </Async>
        </Card>
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title="Current policies">
            <Async state={pols}>
              {(p: any) => (
                <div className="space-y-4">
                  <div><div className="mb-1 text-[11px] font-semibold uppercase text-slate-500">Admission</div>
                    {p.live_admission.length === 0 ? <div className="text-xs text-slate-500">None enforced</div> : <ul className="text-xs">{p.live_admission.map((a: any) => <li key={a.id} className="font-mono">{a.id}: {a.rule} ({a.enforce ? "enforce" : "audit"})</li>)}</ul>}</div>
                  <Table head={["Network policy", "Selects", "Allowed from"]}>
                    {p.live_network.map((n: any) => <tr key={n.namespace + n.name}><td className="td font-mono text-xs">{n.namespace}/{n.name}</td><td className="td font-mono text-[11px]">{JSON.stringify(n.pod_selector)}</td><td className="td font-mono text-[11px]">{n.ingress_from.map((x: any) => `${x.namespace ?? "same"}/${x.app ?? "*"}`).join(", ") || "none"}</td></tr>)}
                  </Table>
                </div>
              )}
            </Async>
          </Card>
          <Card title="RBAC findings">
            <Async state={rbac}>
              {(f: any[]) => f.length === 0 ? <EmptyState title="No findings" /> : (
                <ul className="space-y-2 text-sm">{f.map((x) => <li key={x.id} className="rounded border border-ink-700 p-2"><div className="flex items-center gap-2"><StatusPill status={x.severity === "critical" || x.severity === "high" ? "failed" : "open"} /><span className="font-mono text-xs">{x.subject}</span></div><div className="mt-1 text-xs text-slate-400">{x.issue}</div><div className="text-xs text-slate-500">{x.recommendation}</div></li>)}</ul>
              )}
            </Async>
          </Card>
        </div>
        <Card title="Policy history">
          <Async state={pols}>
            {(p: any) => p.stored.length === 0 ? <EmptyState title="No stored policies" hint="Create versioned policies through POST /api/v1/policies." /> : (
              <Table head={["Policy", "Kind", "Current version", "Versions"]}>
                {p.stored.map((s: any) => <tr key={s.id}><td className="td font-mono text-xs">{s.id}</td><td className="td">{s.kind}</td><td className="td">v{s.current_version}</td><td className="td text-xs">{s.versions.map((v: any) => `v${v.version} ${v.comment || ""}`).join(" / ")}</td></tr>)}
              </Table>
            )}
          </Async>
        </Card>
      </div>
    </>
  );
}
