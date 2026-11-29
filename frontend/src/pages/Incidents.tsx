import { useState } from "react";
import { Async, Card, EmptyState, PageHeader, RiskMeter, SeverityBadge, StatusPill, Table, Timeline } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import { dateTime, seconds } from "../utils/format";

export function IncidentDetail({ id }: { id: string }) {
  const d = useApi(() => api.get(`/incidents/${id}`), [id], ["incident", "response"]);
  return (
    <Async state={d}>
      {(i: any) => (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={i.severity} /><StatusPill status={i.status} />
            <span className="font-mono text-xs text-slate-400">{i.incident_id}</span>
            <span className="text-xs text-slate-500">detected {dateTime(i.detected_at)}</span>
            <span className="text-xs text-slate-500">MTTD {seconds(i.mttd_s)} / MTTR {seconds(i.mttr_s)}</span>
          </div>
          <Card title="Root cause">
            <div className="text-sm text-slate-200">{i.root_cause_rule}</div>
            <div className="mt-1 text-sm text-slate-400">{i.root_cause}</div>
            <div className="mt-1 text-[11px] text-slate-500">Rules: {i.rules.join(", ")} / MITRE {i.mitre}</div>
          </Card>
          <div className="grid gap-4 lg:grid-cols-2">
            <Card title="Timeline"><Timeline items={i.timeline} /></Card>
            <div className="space-y-4">
              {i.blast_radius && i.blast_radius.source && (
                <Card title="Blast radius (before containment)">
                  <RiskMeter score={i.blast_radius.risk.score} />
                  <div className="mt-2 grid grid-cols-2 gap-1 text-xs text-slate-400">
                    <div>Workloads <b className="text-slate-200">{i.blast_radius.counts.workloads}</b></div>
                    <div>Namespaces <b className="text-slate-200">{i.blast_radius.counts.namespaces}</b></div>
                    <div>Critical assets <b className="text-slate-200">{i.blast_radius.counts.critical_assets}</b></div>
                    <div>Attack paths <b className="text-slate-200">{i.blast_radius.counts.paths}</b></div>
                  </div>
                  {i.blast_radius.probabilistic && (
                    <div className="mt-3 rounded border border-ink-700 p-2 text-xs text-slate-400">
                      <b className="text-slate-300">Probabilistic view:</b> expected loss {i.blast_radius.probabilistic.expected_loss} ({Math.round(i.blast_radius.probabilistic.loss_fraction * 100)}% of the maximum),
                      highest chance of reaching a critical asset {Math.round(i.blast_radius.probabilistic.max_critical_probability * 100)}%. Probabilities are assumptions.
                    </div>
                  )}
                  <ul className="mt-3 space-y-1 text-[11px] text-slate-400">
                    {i.blast_radius.risk.components.map((c: any) => <li key={c.name}><b className="text-slate-300">{c.name}</b> {c.value} x {c.weight} = {c.contribution}: {c.reason}</li>)}
                  </ul>
                </Card>
              )}
              <Card title="Affected resources">
                <div className="flex flex-wrap gap-1.5">{i.affected_resources.map((r: string) => <span key={r} className="rounded border border-ink-600 px-1.5 py-0.5 font-mono text-[11px]">{r}</span>)}</div>
              </Card>
            </div>
          </div>
          {i.decision && (
            <Card title="Why this response">
              <ul className="mb-3 list-disc pl-5 text-sm text-slate-300">{i.decision.explanation.map((e: string, k: number) => <li key={k}>{e}</li>)}</ul>
              {i.decision.learner_advice && <div className="mb-2 text-xs text-slate-400">Learner advice (advisory only): <span className="font-mono text-slate-300">{i.decision.learner_advice.playbook}</span></div>}
              <Table head={["Playbook", "Prior", "Blended effectiveness", "Simulated gain", "Foothold removal", "Simulated downtime", "Disruption", "Utility", "Outcome"]}>
                {i.decision.alternatives.map((a: any) => (
                  <tr key={a.playbook}>
                    <td className="td font-mono text-xs">{a.playbook}</td><td className="td">{a.prior_effectiveness ?? a.effectiveness}</td><td className="td">{a.effectiveness}</td>
                    <td className="td">{a.measured ? a.measured.containment_gain : "n/a"}</td><td className="td">{a.measured ? a.measured.persistence_removal : "n/a"}</td>
                    <td className="td">{a.measured ? a.measured.downtime_cost : "n/a"}</td><td className="td">{a.disruption}</td><td className="td">{a.utility}</td><td className="td text-xs">{a.outcome}</td>
                  </tr>
                ))}
              </Table>
            </Card>
          )}
          <Card title="Response actions and recovery">
            {i.responses.length === 0 && i.recoveries.length === 0 ? <EmptyState title="No automated action was taken" hint="The decision level was alert or autonomy was blocked." /> : (
              <ul className="space-y-2 text-sm">
                {i.responses.map((r: any) => <li key={r.response_id} className="flex flex-wrap items-center gap-2"><StatusPill status={r.state} /><span className="font-mono text-xs">{r.playbook}</span><span className="text-xs text-slate-500">{r.duration_ms} ms {r.simulated && "(simulated)"}</span></li>)}
                {i.recoveries.map((r: any) => <li key={r.recovery_id} className="flex flex-wrap items-center gap-2"><StatusPill status={r.state} /><span className="font-mono text-xs">recovery to {r.new_pod}</span><span className="text-xs text-slate-500">{r.duration_ms} ms</span></li>)}
              </ul>
            )}
          </Card>
        </div>
      )}
    </Async>
  );
}

export default function Incidents() {
  const list = useApi(() => api.get("/incidents"), [], ["incident", "reset"]);
  const [sel, setSel] = useState<string | null>(null);
  return (
    <>
      <PageHeader title="Incidents" subtitle="Correlated detections with root cause, blast radius, the decision that was taken and what happened next." />
      <Async state={list}>
        {(items: any[]) => items.length === 0 ? <EmptyState title="No incidents" hint="Run a scenario to create one." /> : (
          <div className="grid gap-5 xl:grid-cols-[380px_1fr]">
            <Card title={`Incidents (${items.length})`} className="h-fit">
              <ul className="space-y-1.5">
                {items.map((i) => (
                  <li key={i.incident_id}>
                    <button onClick={() => setSel(i.incident_id)} className={`w-full rounded border px-3 py-2 text-left ${sel === i.incident_id ? "border-accent-dim bg-ink-700" : "border-ink-700 hover:bg-ink-700/60"}`}>
                      <div className="flex items-center justify-between"><SeverityBadge severity={i.severity} /><StatusPill status={i.status} /></div>
                      <div className="mt-1 font-mono text-xs text-slate-300">{i.workload}</div>
                      <div className="text-[11px] text-slate-500">{i.root_cause_rule}</div>
                    </button>
                  </li>
                ))}
              </ul>
            </Card>
            {sel ? <IncidentDetail id={sel} /> : <EmptyState title="Select an incident" />}
          </div>
        )}
      </Async>
    </>
  );
}
