import { Async, Card, Checks, EmptyState, PageHeader, StatusPill, Table } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import { ms } from "../utils/format";

const STEPS = ["assess", "containment", "credential_remediation", "trusted_config_verification", "fresh_workload_creation", "health_validation",
  "network_policy_restoration", "traffic_restoration", "recovery_verification"];

function Progress({ rec }: { rec: any }) {
  return (
    <ol className="grid grid-cols-1 gap-1.5 sm:grid-cols-3" aria-label="Recovery progress">
      {STEPS.map((name) => {
        const s = rec.steps.find((x: any) => x.name === name);
        const tone = !s ? "border-ink-700 text-slate-600" : s.status === "ok" ? "border-emerald-800 bg-emerald-900/20 text-emerald-300" : "border-red-800 bg-red-900/20 text-red-300";
        return (
          <li key={name} className={`rounded border px-2 py-1.5 text-[11px] ${tone}`} title={s?.detail}>
            <div className="font-semibold">{name.replace(/_/g, " ")}</div>
            <div className="text-[10px] opacity-80">{s ? `${s.status} / ${ms(s.duration_ms)}` : "not reached"}</div>
          </li>
        );
      })}
    </ol>
  );
}

export default function RecoveryCenter() {
  const recs = useApi(() => api.get("/recovery"), [], ["response", "incident", "reset"]);
  const specs = useApi(() => api.get("/recovery/trusted-specs"), [], ["reset"]);
  return (
    <>
      <PageHeader title="Recovery Center" subtitle="Immutable recovery from approved specifications. A compromised workload is never the source of its own replacement." />
      <Async state={recs}>
        {(items: any[]) => items.length === 0 ? <EmptyState title="No recoveries yet" hint="Run the compromised-workload scenario to see the full lifecycle." /> : (
          <div className="space-y-5">
            {items.map((r) => (
              <Card key={r.recovery_id} title={<span className="font-mono normal-case">{r.target}</span>} right={<StatusPill status={r.state} />}>
                <div className="grid gap-4 lg:grid-cols-[1fr_300px]">
                  <div className="space-y-3">
                    <Progress rec={r} />
                    {r.failure && <div className="rounded border border-red-900 bg-red-950/40 p-2 text-xs text-red-200">Failed at {r.failure.step}: {r.failure.reason}{r.rolled_back && ". Rolled back to the contained state."}</div>}
                    {r.verification && <div><div className="mb-1 text-[11px] font-semibold uppercase text-slate-500">Verification</div><Checks checks={r.verification.checks} /></div>}
                  </div>
                  <dl className="space-y-1.5 text-xs">
                    {[["Compromised workload", r.target], ["Replacement", r.new_pod ?? "none"], ["Trusted image", r.trusted_image ?? "n/a"], ["Trusted digest", r.trusted_digest ? r.trusted_digest.slice(0, 26) + "..." : "n/a"],
                      ["Duration", ms(r.duration_ms)], ["Checkpoints", r.checkpoints.join(" > ") || "none"], ["Mode", r.mode]].map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-3"><dt className="text-slate-500">{k}</dt><dd className="break-all text-right font-mono text-slate-300">{v}</dd></div>
                    ))}
                  </dl>
                </div>
              </Card>
            ))}
          </div>
        )}
      </Async>
      <div className="mt-5">
        <Card title="Trusted deployment specifications">
          <Async state={specs}>
            {(s: any[]) => (
              <Table head={["Cluster", "Deployment", "Image", "Digest", "Approved by"]}>
                {s.map((x) => <tr key={x.cluster_id + x.namespace + x.deployment}><td className="td font-mono text-xs">{x.cluster_id}</td><td className="td font-mono text-xs">{x.namespace}/{x.deployment}</td><td className="td text-xs">{x.images.join(", ")}</td><td className="td font-mono text-[11px]">{x.digests[0].slice(0, 19)}...</td><td className="td text-xs">{x.approved_by}</td></tr>)}
              </Table>
            )}
          </Async>
        </Card>
      </div>
    </>
  );
}
