import { createContext, ReactNode, useContext, useState } from "react";
import { BrowserRouter, NavLink, Route, Routes } from "react-router-dom";
import { StatusPill } from "./components/ui";
import { LiveProvider, useLive } from "./hooks/useLive";
import { useApi } from "./hooks/useApi";
import { api } from "./services/api";
import { ROUTES } from "./utils/nav";
import { seconds } from "./utils/format";
import Overview from "./pages/Overview";
import LiveThreats from "./pages/LiveThreats";
import AttackGraph from "./pages/AttackGraph";
import Incidents from "./pages/Incidents";
import AutonomousResponse from "./pages/AutonomousResponse";
import RecoveryCenter from "./pages/RecoveryCenter";
import ClusterExplorer from "./pages/ClusterExplorer";
import SecurityPolicies from "./pages/SecurityPolicies";
import DigitalTwin from "./pages/DigitalTwin";
import AttackSimulator from "./pages/AttackSimulator";
import Integrations from "./pages/Integrations";
import AuditLogs from "./pages/AuditLogs";
import Settings from "./pages/Settings";

const ELEMENTS: Record<string, JSX.Element> = {
  "/": <Overview />,
  "/threats": <LiveThreats />,
  "/graph": <AttackGraph />,
  "/incidents": <Incidents />,
  "/response": <AutonomousResponse />,
  "/recovery": <RecoveryCenter />,
  "/explorer": <ClusterExplorer />,
  "/policies": <SecurityPolicies />,
  "/twin": <DigitalTwin />,
  "/simulator": <AttackSimulator />,
  "/integrations": <Integrations />,
  "/audit": <AuditLogs />,
  "/settings": <Settings />,
};

export const NAV = ROUTES.map((r, i) => ({ ...r, num: String(i + 1).padStart(2, "0"), el: ELEMENTS[r.path] }));

interface ClusterCtx {
  clusterId: string;
  setClusterId: (id: string) => void;
  clusters: string[];
}
const ClusterContext = createContext<ClusterCtx>({ clusterId: "cluster-01", setClusterId: () => {}, clusters: [] });
export const useCluster = () => useContext(ClusterContext);

function Ticker({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="min-w-[64px]">
      <div className="text-[9px] uppercase tracking-[0.16em] text-slate-500">{label}</div>
      <div className="mt-1 text-[12px] tabular-nums text-cream">{value}</div>
    </div>
  );
}

function GridIcon() {
  return (
    <svg width="22" height="22" viewBox="0 0 22 22" aria-hidden="true" fill="#f2efe6">
      {[3, 9, 15].flatMap((x) => [3, 9, 15].map((y) => <circle key={`${x}${y}`} cx={x + 1.5} cy={y + 1.5} r="1.4" />))}
    </svg>
  );
}

function TopBar({ onMenu }: { onMenu: () => void }) {
  const { connected } = useLive();
  const health = useApi(() => api.get("/health"), [], ["settings", "reset"]);
  const metrics = useApi(() => api.get("/metrics"), [], ["event", "incident", "response", "reset"]);
  const { clusterId, setClusterId, clusters } = useCluster();
  const h = health.data;
  const m = metrics.data;
  const sim = !h || h.mode === "simulation";
  const dash = "--";
  return (
    <header className="flex flex-wrap items-center gap-x-6 gap-y-3 bg-ink-900 px-6 py-4">
      <button aria-label="Menu" className="p-1 hover:opacity-70" onClick={onMenu}>
        <GridIcon />
      </button>
      <span className="hidden h-8 w-px bg-ink-700 sm:block" />
      <div className="flex flex-wrap gap-x-7 gap-y-2">
        <Ticker label="Open incidents" value={m ? m.incidents_open : dash} />
        <Ticker label="Detections" value={m ? m.detections : dash} />
        <Ticker label="Events" value={m ? m.events_ingested : dash} />
        <Ticker label="MTTD" value={m ? seconds(m.mean_time_to_detect_s) : dash} />
      </div>
      <span className="hidden h-8 w-px bg-ink-700 md:block" />
      <div className="flex flex-wrap gap-x-7 gap-y-2">
        <Ticker label="Quarantined" value={m ? m.quarantined_workloads : dash} />
        <Ticker label="Risk" value={m ? m.current_risk_score.toFixed(1) : dash} />
        <Ticker
          label="Mode"
          value={
            <span data-testid="mode-badge" title={sim ? "All cluster state is in memory. No real cluster is touched." : "Connected to a real cluster"} className={sim ? "text-[#e6c36a]" : "text-red-400"}>
              {health.loading && !h ? "Checking" : sim ? "Simulation mode" : "Live cluster"}
            </span>
          }
        />
        {h?.kill_switch && <Ticker label="Safety" value={<span className="text-red-400">Kill switch engaged</span>} />}
        {h && !h.autonomous_response && <StatusPill status="alerted" />}
      </div>
      <div className="ml-auto flex items-center gap-5 text-[11px]">
        <label className="flex items-center gap-2 text-slate-500">
          <span className="uppercase tracking-[0.14em]">Cluster</span>
          <select className="input py-1" value={clusterId} onChange={(e) => setClusterId(e.target.value)} aria-label="Cluster">
            {(clusters.length ? clusters : [clusterId]).map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </label>
        <span className="flex items-center gap-2 uppercase tracking-[0.14em] text-slate-500" title="Server-sent events stream">
          <span className={`h-2 w-2 rounded-full ${connected ? "bg-emerald-400" : "bg-slate-600"}`} />
          {connected ? "Live" : "Offline"}
        </span>
        {(health.error || metrics.error) && <span className="text-red-400">API unreachable</span>}
        <div className="flex items-center gap-3">
          <div className="grid h-9 w-9 place-items-center rounded-full bg-ink-600 text-[12px] text-cream">OP</div>
          <div className="leading-tight">
            <div className="text-[11px] uppercase text-cream">Operator</div>
            <div className="text-[9px] uppercase tracking-[0.14em] text-slate-500">{h ? h.mode : dash}</div>
          </div>
        </div>
      </div>
    </header>
  );
}

function Shell() {
  const health = useApi(() => api.get("/health"), []);
  const [clusterId, setClusterId] = useState("cluster-01");
  const [open, setOpen] = useState(false);
  const groups = Array.from(new Set(NAV.map((n) => n.group)));
  return (
    <ClusterContext.Provider value={{ clusterId, setClusterId, clusters: health.data?.clusters ?? [] }}>
      <div className="min-h-screen bg-ink-950 p-3 sm:p-5">
        <div className="mx-auto max-w-[1500px] bg-ink-900">
          <TopBar onMenu={() => setOpen((o) => !o)} />
          {open && <button aria-label="Close menu" className="fixed inset-0 z-20 bg-black/50" onClick={() => setOpen(false)} />}
          <aside className={`fixed left-0 top-0 z-30 h-full w-[320px] overflow-y-auto bg-ink-850 p-6 transition-transform duration-200 ${open ? "translate-x-0" : "invisible -translate-x-full"}`}>
            <div className="mb-8 text-[18px] uppercase tracking-[0.06em] text-cream">Security Fabric</div>
            <nav aria-label="Main">
              {groups.map((g) => (
                <div key={g} className="mb-6">
                  <div className="micro mb-2">{g}</div>
                  <div className="grid gap-1">
                    {NAV.filter((n) => n.group === g).map((n) => (
                      <NavLink
                        key={n.path}
                        to={n.path}
                        end={n.path === "/"}
                        aria-label={n.label}
                        onClick={() => setOpen(false)}
                        className={({ isActive }) => `flex items-center gap-3 px-3 py-2.5 text-[13px] uppercase tracking-wider ${isActive ? "bg-[#4f6289] text-cream" : "text-slate-400 hover:bg-ink-800 hover:text-cream"}`}
                      >
                        <span aria-hidden="true" className="text-[10px] opacity-60">{n.num}</span>
                        <span>{n.label}</span>
                      </NavLink>
                    ))}
                  </div>
                </div>
              ))}
            </nav>
          </aside>
          <main className="p-3 pt-0 sm:p-5 sm:pt-2">
            <Routes>
              {NAV.map((n) => (
                <Route key={n.path} path={n.path} element={n.el} />
              ))}
            </Routes>
          </main>
        </div>
      </div>
    </ClusterContext.Provider>
  );
}

export default function App() {
  return (
    <LiveProvider>
      <BrowserRouter>
        <Shell />
      </BrowserRouter>
    </LiveProvider>
  );
}
