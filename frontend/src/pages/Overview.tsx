import { Link } from "react-router-dom";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Async, Card, EmptyState, PageHeader, SeverityBadge, Stat, StatusPill, Table, Tile } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import { SEVERITY_ORDER, pct, seconds, timeShort } from "../utils/format";

function ArrowLink({ to, label, dark = false }: { to: string; label: string; dark?: boolean }) {
  return (
    <Link to={to} aria-label={label} className={`grid h-10 w-10 shrink-0 place-items-center rounded-full text-[16px] ${dark ? "bg-ink-800 text-cream" : "bg-cream text-ink-800"}`}>
      &#8599;
    </Link>
  );
}

function Ring({ value, label }: { value: number; label: string }) {
  const r = 92;
  const c = 2 * Math.PI * r;
  const frac = Math.max(0, Math.min(1, value / 100));
  return (
    <div className="relative mx-auto grid h-[210px] w-[210px] place-items-center" role="img" aria-label={`${label} ${value.toFixed(1)} out of 100`}>
      <svg width="210" height="210" viewBox="0 0 210 210" className="absolute inset-0 -rotate-90">
        <circle cx="105" cy="105" r={r} fill="none" stroke="#2c2c31" strokeWidth="6" />
        <circle cx="105" cy="105" r={r} fill="none" stroke="#4f6289" strokeWidth="6" strokeDasharray={`${c * frac} ${c}`} />
      </svg>
      <div className="text-center">
        <div className="text-[40px] leading-none tabular-nums text-cream">{value.toFixed(1)}</div>
        <div className="mt-2 text-[11px] uppercase tracking-[0.14em]">{label}</div>
      </div>
    </div>
  );
}

function LoopArt() {
  return (
    <svg viewBox="0 0 260 150" className="absolute left-0 top-0 h-[150px] w-full" fill="none" stroke="#f2efe6" strokeOpacity="0.45" aria-hidden="true">
      <circle cx="150" cy="10" r="110" />
      <path d="M150 10 L190 -30 M150 10 L40 10 M150 10 L120 120" />
    </svg>
  );
}

export default function Overview() {
  const m = useApi(() => api.get("/metrics"), [], ["event", "incident", "response", "reset"]);
  const inc = useApi(() => api.get("/incidents?limit=6"), [], ["incident", "reset"]);
  return (
    <>
      <PageHeader title="Overview" subtitle="The detect, analyze, contain, rebuild, validate, adapt loop. Every figure comes from the backend." />
      <Async state={m}>
        {(d) => {
          const sev = SEVERITY_ORDER.map((s) => ({ name: s, count: d.detections_by_severity?.[s] ?? 0 }));
          const peak = Math.max(0, ...sev.map((s) => s.count));
          const rules = Object.entries(d.detections_by_rule ?? {}).map(([name, count]) => ({ name, count: count as number }));
          const empty = d.events_ingested === 0;
          const rate = d.response_success_rate as number | null;
          return (
            <div className="space-y-3">
              {empty && (
                <EmptyState title="No events have been ingested yet" hint="Metrics stay at zero until events arrive. Run a scenario to generate real pipeline activity."
                  action={<Link to="/simulator" className="btn btn-primary">Open Attack Simulator</Link>} />
              )}
              <div className="grid auto-rows-[128px] grid-cols-12 gap-3">
                <div className="col-span-12 row-span-1 sm:col-span-6 lg:col-span-3">
                  <Stat label="Active threats" value={d.active_threats} of={d.incidents_total} variant="blue" />
                </div>
                <div className="col-span-12 row-span-1 sm:col-span-6 lg:col-span-3 lg:row-start-2">
                  <Stat label="Critical incidents" value={d.incidents_critical} of={d.incidents_open} />
                </div>
                <Tile label="Recovery operations" className="col-span-12 row-span-2 sm:col-span-6 lg:col-span-3 lg:col-start-4 lg:row-start-1"
                  footer={<div className="flex justify-between"><span>Responses</span><span>{d.responses_total}</span></div>}>
                  <div className="flex items-end justify-between">
                    <div className="text-[56px] leading-none tabular-nums text-cream">{d.recoveries_succeeded}</div>
                    <div className="pb-1 text-[13px] opacity-80">/ {d.recoveries_total}</div>
                  </div>
                  <div className="mt-1 text-[10px] uppercase tracking-wider opacity-60">succeeded / total</div>
                </Tile>
                <Tile label="Detections by severity" className="col-span-12 row-span-2 sm:col-span-6 lg:col-span-6 lg:col-start-7 lg:row-start-1"
                  right={<span className="micro">{d.detections} total</span>}>
                  <div className="flex items-end justify-between gap-4">
                    <div>
                      <div className="text-[56px] leading-none tabular-nums text-cream">{d.detections}</div>
                      <div className="mt-2 text-[10px] uppercase tracking-wider opacity-60">{d.false_positives} false positives / {d.events_ingested} events</div>
                    </div>
                    <div className="h-[110px] w-[55%]">
                      <ResponsiveContainer>
                        <BarChart data={sev} margin={{ top: 4, right: 0, left: 0, bottom: 0 }}>
                          <XAxis dataKey="name" stroke="#6b6b73" fontSize={10} tickLine={false} axisLine={false} />
                          <YAxis hide allowDecimals={false} />
                          <Tooltip cursor={false} contentStyle={{ background: "#101116", border: "1px solid #2c2c31", fontSize: 11 }} />
                          <Bar dataKey="count">{sev.map((s) => <Cell key={s.name} fill={s.count > 0 && s.count === peak ? "#4f6289" : "#adada3"} />)}</Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </Tile>

                <Tile label="Recent incidents" className="col-span-12 row-span-3 sm:col-span-6 lg:col-span-3 lg:row-start-3" right={<ArrowLink to="/incidents" label="All incidents" />}>
                  <Async state={inc}>
                    {(list: any[]) => list.length === 0 ? <div className="text-[12px] opacity-60">No incidents</div> : (
                      <ul className="space-y-3">
                        {list.map((i) => (
                          <li key={i.incident_id} className="border-b border-white/10 pb-2">
                            <div className="flex items-center justify-between gap-2"><SeverityBadge severity={i.severity} /><StatusPill status={i.status} /></div>
                            <div className="mt-1 truncate text-[12px] text-cream">{i.workload}</div>
                            <div className="text-[10px] opacity-60">{timeShort(i.created_at)}</div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </Async>
                </Tile>
                <Tile tone="blue" label="Self-healing loop" className="relative col-span-12 row-span-3 overflow-hidden sm:col-span-6 lg:col-span-3 lg:row-start-3"
                  footer={<div className="flex gap-2" aria-hidden="true">{[0, 1, 2, 3, 4, 5].map((i) => <span key={i} className={`h-2.5 w-2.5 rounded-full border border-cream ${i === 2 ? "bg-cream" : ""}`} />)}</div>}>
                  <LoopArt />
                  <div className="relative mt-[150px]">
                    <div className="text-[24px] uppercase leading-tight tracking-[0.04em]">Detect, analyze, contain, rebuild, validate, adapt</div>
                    <p className="mt-4 text-[11px] uppercase leading-relaxed opacity-80">Each incident moves through the loop and ends in a verified recovery or a human decision. Nothing on this page is invented.</p>
                  </div>
                </Tile>
                <Tile label="Response success rate" className="col-span-12 row-span-2 sm:col-span-6 lg:col-span-3 lg:row-start-3">
                  <div className="flex items-end justify-between">
                    <div className="text-[44px] leading-none tabular-nums text-cream">{pct(rate)}</div>
                    <div className="pb-1 text-[13px] opacity-80">{rate === null ? "no finished responses" : `/ ${d.responses_total}`}</div>
                  </div>
                  <div className="mt-4 h-1.5 bg-ink-700"><div className="h-full bg-[#4f6289]" style={{ width: `${Math.round((rate ?? 0) * 100)}%` }} /></div>
                </Tile>
                <Tile label="Highest open risk" className="col-span-12 row-span-2 sm:col-span-6 lg:col-span-3 lg:row-start-3">
                  <Ring value={d.current_risk_score} label="Risk score" />
                </Tile>
                <Tile tone="sand" label="Attack simulator" className="col-span-12 row-span-1 lg:col-span-6 lg:row-start-5"
                  right={<ArrowLink to="/simulator" label="Open attack simulator" dark />}>
                  <div className="flex items-end justify-between">
                    <div className="text-[26px] uppercase leading-tight">Run a<br />scenario</div>
                    <div className="text-[12px] uppercase tracking-wider">Safe and synthetic</div>
                  </div>
                </Tile>

                <div className="col-span-6 row-span-1 lg:col-span-3"><Stat label="Mean time to detect" value={seconds(d.mean_time_to_detect_s)} sub="event to detection" /></div>
                <div className="col-span-6 row-span-1 lg:col-span-3"><Stat label="Mean time to recover" value={seconds(d.mean_time_to_recover_s)} sub="detection to resolve" /></div>
                <div className="col-span-6 row-span-1 lg:col-span-3"><Stat label="Quarantined workloads" value={d.quarantined_workloads} /></div>
                <div className="col-span-6 row-span-1 lg:col-span-3"><Stat label="Detections" value={d.detections} sub={`${d.false_positives} false positives`} /></div>
              </div>
              <p className="micro px-1">{d.timing_note}</p>
              <div className="grid gap-3 lg:grid-cols-2">
                <Card title="Cluster health">
                  <Table head={["Cluster", "Pods", "Unhealthy", "Quarantined", "Privileged"]}>
                    {Object.values<any>(d.clusters).map((c) => (
                      <tr key={c.cluster_id}>
                        <td className="td text-xs">{c.cluster_id}</td><td className="td">{c.pods}</td>
                        <td className="td">{c.unhealthy_pods}</td><td className="td">{c.quarantined_pods}</td><td className="td">{c.privileged_pods}</td>
                      </tr>
                    ))}
                  </Table>
                </Card>
                <Card title="Detections by rule">
                  {rules.length === 0 ? <EmptyState title="No detections yet" /> : (
                    <div className="h-44">
                      <ResponsiveContainer>
                        <BarChart data={rules}>
                          <XAxis dataKey="name" stroke="#6b6b73" fontSize={10} tickLine={false} axisLine={false} />
                          <YAxis allowDecimals={false} stroke="#6b6b73" fontSize={10} tickLine={false} axisLine={false} />
                          <Tooltip cursor={false} contentStyle={{ background: "#101116", border: "1px solid #2c2c31", fontSize: 11 }} />
                          <Bar dataKey="count" fill="#adada3" />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </Card>
              </div>
            </div>
          );
        }}
      </Async>
    </>
  );
}
