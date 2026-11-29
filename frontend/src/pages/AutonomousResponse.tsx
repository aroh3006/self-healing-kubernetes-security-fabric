import { useState } from "react";
import { Async, Card, Checks, EmptyState, PageHeader, StatusPill, Table } from "../components/ui";
import { LearnerPanel } from "../components/ResearchPanels";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import { dateTime } from "../utils/format";

function ResponseDetail({ r, onChange }: { r: any; onChange: () => void }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const rollback = async () => {
    setBusy(true); setErr(null);
    try { await api.post(`/responses/${r.response_id}/rollback`); onChange(); } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  const canRollback = r.rollback.available && r.state === "succeeded" && !r.rollback.executed;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <StatusPill status={r.state} /><span className="font-semibold text-slate-200">{r.title}</span>
        <span className="font-mono text-xs text-slate-500">{r.response_id}</span>
        {r.simulated && <span className="rounded border border-amber-800 bg-amber-900/30 px-1.5 text-[11px] text-amber-300">simulated cluster</span>}
        {r.idempotent_replay && <span className="text-[11px] text-slate-500">replayed (idempotent)</span>}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Trigger and preconditions">
          <div className="text-xs text-slate-400">Target <span className="font-mono text-slate-300">{JSON.stringify(r.target)}</span></div>
          <div className="mt-1 text-xs text-slate-400">Detections {r.trigger.length ? r.trigger.join(", ") : "manual"}</div>
          <div className="mt-2 text-sm">{r.preconditions.ok ? <span className="text-emerald-400">Preconditions met</span> : <span className="text-red-400">{r.preconditions.failures.join("; ")}</span>}</div>
        </Card>
        <Card title="Risk assessment">
          {r.risk_assessment ? (<>
            <div className="text-sm text-slate-300">Estimated disruption <b>{r.risk_assessment.estimated_disruption}</b></div>
            <ul className="mt-1 list-disc pl-5 text-xs text-slate-400">{r.risk_assessment.notes.map((n: string, i: number) => <li key={i}>{n}</li>)}</ul>
          </>) : <span className="text-xs text-slate-500">not computed</span>}
        </Card>
      </div>
      <Card title="Execution timeline">
        <ol className="space-y-1 text-sm">
          {r.steps.map((s: any, i: number) => <li key={i} className="flex gap-2"><span className={s.ok ? "text-emerald-400" : "text-amber-400"}>{s.ok ? "done" : "retry"}</span><span className="text-slate-300">{s.step}</span></li>)}
          {r.steps.length === 0 && <li className="text-slate-500">No steps executed. {r.error}</li>}
        </ol>
        {r.error && <div className="mt-2 text-xs text-red-300">Error: {r.error}</div>}
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Verification">{r.verification.length ? <Checks checks={r.verification} /> : <span className="text-xs text-slate-500">no verification recorded</span>}</Card>
        <Card title="Rollback" right={canRollback && <button className="btn btn-danger" disabled={busy} onClick={rollback}>Roll back</button>}>
          <div className="text-sm text-slate-300">{r.rollback.available ? (r.rollback.executed ? "Rolled back" : "Available") : "Not available for this playbook"}</div>
          <ul className="mt-1 list-disc pl-5 text-xs text-slate-400">{r.rollback.steps.map((s: string, i: number) => <li key={i}>{s}</li>)}</ul>
          {err && <div className="mt-2 text-xs text-red-300">{err}</div>}
        </Card>
      </div>
    </div>
  );
}

export default function AutonomousResponse() {
  const list = useApi(() => api.get("/responses"), [], ["response", "reset"]);
  const books = useApi(() => api.get("/playbooks"), []);
  const [sel, setSel] = useState<string | null>(null);
  return (
    <>
      <PageHeader title="Autonomous Response" subtitle="Playbook executions with preconditions, risk assessment, verification and rollback. State comes from the response executor." />
      <div className="mb-5">
        <Card title="Playbook catalogue">
          <Async state={books}>
            {(b: any[]) => (
              <Table head={["Playbook", "Description", "Prior disruption", "Reversible"]}>
                {b.map((p) => <tr key={p.name}><td className="td font-mono text-xs">{p.name}</td><td className="td text-xs text-slate-400">{p.description}</td><td className="td">{p.estimated_disruption}</td><td className="td">{p.reversible ? "yes" : "no"}</td></tr>)}
              </Table>
            )}
          </Async>
        </Card>
      </div>
      <div className="mb-5"><LearnerPanel /></div>
      <Async state={list}>
        {(items: any[]) => items.length === 0 ? <EmptyState title="No responses executed" hint="Responses appear when the decision engine contains or recovers a threat." /> : (
          <div className="grid gap-5 xl:grid-cols-[360px_1fr]">
            <Card title={`Executions (${items.length})`} className="h-fit">
              <ul className="space-y-1.5">
                {items.map((r) => (
                  <li key={r.response_id}>
                    <button onClick={() => setSel(r.response_id)} className={`w-full rounded border px-3 py-2 text-left ${sel === r.response_id ? "border-accent-dim bg-ink-700" : "border-ink-700 hover:bg-ink-700/60"}`}>
                      <div className="flex items-center justify-between"><span className="font-mono text-xs text-slate-200">{r.playbook}</span><StatusPill status={r.state} /></div>
                      <div className="text-[11px] text-slate-500">{dateTime(r.started_at)} / {r.duration_ms} ms</div>
                    </button>
                  </li>
                ))}
              </ul>
            </Card>
            {sel && items.find((r) => r.response_id === sel) ? <ResponseDetail r={items.find((r) => r.response_id === sel)} onChange={list.reload} /> : <EmptyState title="Select an execution" />}
          </div>
        )}
      </Async>
    </>
  );
}
