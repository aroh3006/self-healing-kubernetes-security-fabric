import { useMemo, useState } from "react";
import { useCluster } from "../App";
import AttackGraphView, { NODE_TYPES } from "../components/AttackGraphView";
import { Card, EmptyState, ErrorState, Loading, PageHeader, RiskMeter } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";

export default function AttackGraph() {
  const { clusterId } = useCluster();
  const [incidentId, setIncidentId] = useState("");
  const [structural, setStructural] = useState(false);
  const [hidden, setHidden] = useState<Set<string>>(new Set(["container", "role", "cluster"]));
  const [selected, setSelected] = useState<{ kind: string; data: any } | null>(null);
  const [pathIdx, setPathIdx] = useState<number | null>(null);
  const incidents = useApi(() => api.get("/incidents?limit=50"), [], ["incident", "reset"]);
  const graph = useApi(
    () => api.get(`/attack-graph?cluster_id=${clusterId}&structural=${structural}${incidentId ? `&incident_id=${incidentId}` : ""}`),
    [clusterId, incidentId, structural],
    ["incident", "response", "reset"],
  );
  const br = graph.data?.blast_radius;
  const path = useMemo(() => (br && pathIdx !== null ? br.attack_paths[pathIdx]?.nodes ?? null : null), [br, pathIdx]);
  const toggle = (t: string) => setHidden((h) => { const n = new Set(h); n.has(t) ? n.delete(t) : n.add(t); return n; });

  return (
    <>
      <PageHeader title="Attack Graph" subtitle="Built from actual cluster relationships. Purple edges are attack edges. Pick an incident to overlay its blast radius and attack paths."
        right={
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select className="input" value={incidentId} onChange={(e) => { setIncidentId(e.target.value); setPathIdx(null); }} aria-label="Incident overlay">
              <option value="">No incident overlay</option>
              {(incidents.data ?? []).map((i: any) => <option key={i.incident_id} value={i.incident_id}>{i.workload} ({i.severity})</option>)}
            </select>
            <label className="flex items-center gap-1"><input type="checkbox" checked={structural} onChange={(e) => setStructural(e.target.checked)} /> structural edges</label>
          </div>
        } />
      <div className="mb-3 flex flex-wrap gap-2 text-[11px]" aria-label="Resource filter">
        {NODE_TYPES.map((t) => (
          <label key={t} className={`cursor-pointer rounded border px-2 py-0.5 ${hidden.has(t) ? "border-ink-700 text-slate-600" : "border-ink-600 text-slate-300"}`}>
            <input type="checkbox" className="mr-1" checked={!hidden.has(t)} onChange={() => toggle(t)} />{t}
          </label>
        ))}
      </div>
      {graph.error ? <ErrorState error={graph.error} onRetry={graph.reload} /> : graph.loading && !graph.data ? <Loading label="Building graph" /> : graph.data && (
        <div className="grid gap-5 xl:grid-cols-[1fr_340px]">
          <div>
            <AttackGraphView data={graph.data} hiddenTypes={hidden} onSelect={setSelected} highlightPath={path} />
            <div className="mt-2 text-xs text-slate-500">{graph.data.stats.nodes} nodes, {graph.data.stats.edges} edges. Scroll to zoom, drag to pan, click to inspect.</div>
          </div>
          <div className="space-y-4">
            <Card title="Selection">
              {!selected ? <EmptyState title="Nothing selected" hint="Click a node or an edge." /> : (
                <dl className="space-y-1 font-mono text-[11px]">
                  <div className="text-xs font-semibold uppercase text-accent">{selected.kind}</div>
                  {Object.entries(selected.data).filter(([k]) => !["id", "source", "target"].includes(k) || selected.kind === "edge" || k === "id").map(([k, v]) => (
                    <div key={k} className="flex justify-between gap-3"><dt className="text-slate-500">{k}</dt><dd className="break-all text-right text-slate-300">{String(v)}</dd></div>
                  ))}
                </dl>
              )}
            </Card>
            {br && br.source && (
              <Card title="Blast radius">
                <div className="mb-2 text-sm text-slate-300">{br.source_label}</div>
                <RiskMeter score={br.risk.score} />
                <div className="mt-3 grid grid-cols-2 gap-2 text-xs text-slate-400">
                  <div>Workloads <b className="text-slate-200">{br.counts.workloads}</b></div>
                  <div>Namespaces <b className="text-slate-200">{br.counts.namespaces}</b></div>
                  <div>Critical assets <b className="text-slate-200">{br.counts.critical_assets}</b></div>
                  <div>Secrets <b className="text-slate-200">{br.counts.secrets}</b></div>
                </div>
                <div className="mt-3 text-[11px] font-semibold uppercase text-slate-500">Attack paths</div>
                <ul className="mt-1 space-y-1">
                  {br.attack_paths.map((p: any, i: number) => (
                    <li key={i}>
                      <button className={`w-full rounded border px-2 py-1 text-left text-[11px] ${pathIdx === i ? "border-red-700 bg-red-900/30" : "border-ink-700 hover:bg-ink-700"}`} onClick={() => setPathIdx(pathIdx === i ? null : i)}>
                        {p.labels.join(" > ")} <span className="text-slate-500">(cost {p.cost})</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </Card>
            )}
          </div>
        </div>
      )}
    </>
  );
}
