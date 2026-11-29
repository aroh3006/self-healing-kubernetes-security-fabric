import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Async, Card, EmptyState, PageHeader, RiskMeter, SeverityBadge, Stat, StatusPill, Table } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import { SEVERITY_ORDER, SEV_COLOR, pct, riskColor, seconds, timeShort } from "../utils/format";

export default function Overview() {
  const m = useApi(() => api.get("/metrics"), [], ["event", "incident", "response", "reset"]);
  const inc = useApi(() => api.get("/incidents?limit=6"), [], ["incident", "reset"]);
  return (
    <>
      <PageHeader title="Overview" subtitle="Current state of the detect, analyze, contain, rebuild, validate, adapt loop. Every figure comes from the backend." />
      <Async state={m}>
        {(d) => {
          const sev = SEVERITY_ORDER.map((s) => ({ name: s, count: d.detections_by_severity?.[s] ?? 0 }));
          const rules = Object.entries(d.detections_by_rule ?? {}).map(([name, count]) => ({ name, count: count as number }));
          const empty = d.events_ingested === 0;
          return (
            <div className="space-y-5">
              {empty && (
                <EmptyState title="No events have been ingested yet" hint="Metrics stay at zero until events arrive. Run a scenario to generate real pipeline activity."
                  action={<Link to="/simulator" className="btn btn-primary">Open Attack Simulator</Link>} />
              )}
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                <Stat label="Active threats" value={d.active_threats} tone={d.active_threats ? SEV_COLOR.high : undefined} />
                <Stat label="Critical incidents" value={d.incidents_critical} tone={d.incidents_critical ? SEV_COLOR.critical : undefined} />
                <Stat label="Quarantined workloads" value={d.quarantined_workloads} />
                <Stat label="Recovery operations" value={`${d.recoveries_succeeded}/${d.recoveries_total}`} sub="succeeded / total" />
                <Stat label="Detections" value={d.detections} sub={`${d.false_positives} false positives, ${d.events_ingested} events`} />
                <Stat label="Response success rate" value={pct(d.response_success_rate)} sub={d.response_success_rate === null ? "no finished responses" : `${d.responses_total} responses`} />
                <Stat label="Mean time to detect" value={seconds(d.mean_time_to_detect_s)} sub="event timestamp to detection" />
                <Stat label="Mean time to recover" value={seconds(d.mean_time_to_recover_s)} sub="detection to verified resolve" />
                <div className="card col-span-2 p-4 lg:col-span-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Highest open risk score</div>
                  <div className="mt-1 text-2xl font-semibold tabular-nums" style={{ color: riskColor(d.current_risk_score) }}>{d.current_risk_score.toFixed(1)}</div>
                  <RiskMeter score={d.current_risk_score} />
                </div>
              </div>
              <p className="text-xs text-slate-500">{d.timing_note}</p>
              <div className="grid gap-5 lg:grid-cols-2">
                <Card title="Detections by severity">
                  <div className="h-52">
                    <ResponsiveContainer>
                      <BarChart data={sev}>
                        <CartesianGrid stroke="#1f2a4d" vertical={false} />
                        <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                        <YAxis allowDecimals={false} stroke="#64748b" fontSize={11} />
                        <Tooltip contentStyle={{ background: "#0b1020", border: "1px solid #25325c" }} />
                        <Bar dataKey="count">{sev.map((s) => <Cell key={s.name} fill={SEV_COLOR[s.name]} />)}</Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </Card>
                <Card title="Detections by rule">
                  {rules.length === 0 ? <EmptyState title="No detections yet" /> : (
                    <div className="h-52">
                      <ResponsiveContainer>
                        <BarChart data={rules}>
                          <CartesianGrid stroke="#1f2a4d" vertical={false} />
                          <XAxis dataKey="name" stroke="#64748b" fontSize={10} />
                          <YAxis allowDecimals={false} stroke="#64748b" fontSize={11} />
                          <Tooltip contentStyle={{ background: "#0b1020", border: "1px solid #25325c" }} />
                          <Bar dataKey="count" fill="#9aa1ad" />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </Card>
              </div>
              <div className="grid gap-5 lg:grid-cols-2">
                <Card title="Cluster health">
                  <Table head={["Cluster", "Pods", "Unhealthy", "Quarantined", "Privileged"]}>
                    {Object.values<any>(d.clusters).map((c) => (
                      <tr key={c.cluster_id}>
                        <td className="td font-mono text-xs">{c.cluster_id}</td><td className="td">{c.pods}</td>
                        <td className="td">{c.unhealthy_pods}</td><td className="td">{c.quarantined_pods}</td><td className="td">{c.privileged_pods}</td>
                      </tr>
                    ))}
                  </Table>
                </Card>
                <Card title="Recent incidents" right={<Link className="text-xs text-accent" to="/incidents">All incidents</Link>}>
                  <Async state={inc}>
                    {(list: any[]) => list.length === 0 ? <EmptyState title="No incidents" /> : (
                      <Table head={["Time", "Severity", "Workload", "Status"]}>
                        {list.map((i) => (
                          <tr key={i.incident_id}>
                            <td className="td font-mono text-xs">{timeShort(i.created_at)}</td>
                            <td className="td"><SeverityBadge severity={i.severity} /></td>
                            <td className="td font-mono text-xs">{i.workload}</td>
                            <td className="td"><StatusPill status={i.status} /></td>
                          </tr>
                        ))}
                      </Table>
                    )}
                  </Async>
                </Card>
              </div>
            </div>
          );
        }}
      </Async>
    </>
  );
}
