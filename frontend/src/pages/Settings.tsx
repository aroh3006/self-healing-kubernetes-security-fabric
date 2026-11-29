import { useState } from "react";
import { Async, Card, PageHeader, Table } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";

export default function Settings() {
  const s = useApi(() => api.get("/settings"), [], ["settings", "reset"]);
  const rules = useApi(() => api.get("/detection-rules"), [], ["reset"]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const call = async (fn: () => Promise<any>, ok: string) => {
    setErr(null); setMsg(null);
    try { await fn(); setMsg(ok); s.reload(); rules.reload(); } catch (e: any) { setErr(e.message); }
  };
  return (
    <>
      <PageHeader title="Settings" subtitle="Operational controls. Changing these needs the admin role when authentication is enabled." />
      {msg && <div role="status" className="mb-3 rounded border border-emerald-800 bg-emerald-900/20 p-2 text-sm text-emerald-200">{msg}</div>}
      {err && <div role="alert" className="mb-3 rounded border border-red-800 bg-red-900/30 p-2 text-sm text-red-200">{err}</div>}
      <Async state={s}>
        {(d: any) => (
          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="Remediation safety">
              <div className="space-y-4 text-sm">
                <div className="flex items-center justify-between gap-3">
                  <div><div className="font-medium text-slate-200">Kill switch</div><div className="text-xs text-slate-500">Stops all autonomous and manual remediation immediately. Detection continues.</div></div>
                  <button className={`btn ${d.kill_switch ? "" : "btn-danger"}`} onClick={() => call(() => api.post("/settings/kill-switch", { engaged: !d.kill_switch }), d.kill_switch ? "Kill switch released" : "Kill switch engaged")}>{d.kill_switch ? "Release" : "Engage"}</button>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <div><div className="font-medium text-slate-200">Autonomous response</div><div className="text-xs text-slate-500">When off the platform alerts and recommends but takes no action.</div></div>
                  <button className="btn" onClick={() => call(() => api.post("/settings/autonomy", { enabled: !d.autonomous_response }), "Autonomy updated")}>{d.autonomous_response ? "Disable" : "Enable"}</button>
                </div>
                <div className="text-xs text-slate-400">Real cluster remediation allowed: <b>{d.real_remediation_allowed ? "yes" : "no"}</b>. Protected namespaces: {d.protected_namespaces.join(", ")}.</div>
              </div>
            </Card>
            <Card title="Runtime">
              <dl className="space-y-1 text-sm">
                {[["Mode", d.mode], ["Authentication", d.auth_enabled ? "enabled" : "disabled (local development)"], ["Dedupe window", `${d.dedupe_window_seconds}s`], ["Correlation window", `${d.correlation_window_seconds}s`], ["Rate limit", `${d.rate_limit_per_minute}/min`]].map(([k, v]) => <div key={k} className="flex justify-between"><dt className="text-slate-500">{k}</dt><dd className="text-slate-300">{v}</dd></div>)}
              </dl>
              {d.mode === "simulation" && <button className="btn btn-danger mt-4" onClick={() => call(() => api.post("/simulations/reset"), "Simulation reset")}>Reset simulation</button>}
            </Card>
          </div>
        )}
      </Async>
      <div className="mt-5">
        <Card title="Detection rules">
          <Async state={rules}>
            {(r: any[]) => (
              <Table head={["Rule", "Name", "Severity", "MITRE", "Enabled"]}>
                {r.map((x) => (
                  <tr key={x.id}>
                    <td className="td font-mono text-xs">{x.id}</td><td className="td"><div className="text-sm">{x.name}</div><div className="text-[11px] text-slate-500">{x.description}</div></td>
                    <td className="td text-xs">{x.severity}</td><td className="td text-xs">{x.mitre}</td>
                    <td className="td"><input type="checkbox" aria-label={`Toggle ${x.id}`} checked={x.enabled} onChange={(e) => call(() => api.patch(`/detection-rules/${x.id}`, { enabled: e.target.checked }), `${x.id} ${e.target.checked ? "enabled" : "disabled"}`)} /></td>
                  </tr>
                ))}
              </Table>
            )}
          </Async>
        </Card>
      </div>
    </>
  );
}
