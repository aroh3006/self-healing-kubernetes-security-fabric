import { createContext, useContext, useState } from "react";
import { BrowserRouter, NavLink, Route, Routes } from "react-router-dom";
import { StatusPill } from "./components/ui";
import { LiveProvider, useLive } from "./hooks/useLive";
import { useApi } from "./hooks/useApi";
import { api } from "./services/api";
import { ROUTES } from "./utils/nav";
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

function TopBar() {
  const { connected } = useLive();
  const health = useApi(() => api.get("/health"), [], ["settings", "reset"]);
  const { clusterId, setClusterId, clusters } = useCluster();
  const h = health.data;
  const sim = !h || h.mode === "simulation";
  return (
    <header className="flex flex-wrap items-center gap-3 border-b border-ink-700 px-10 py-3">
      <span
        data-testid="mode-badge"
        className={`rounded border px-2 py-0.5 text-[11px] font-bold uppercase tracking-[0.14em] ${sim ? "border-amber-800 bg-amber-900/20 text-amber-300" : "border-red-700 bg-red-900/40 text-red-300"}`}
        title={sim ? "All cluster state is in memory. No real cluster is touched." : "Connected to a real cluster"}
      >
        {health.loading && !h ? "Checking" : sim ? "Simulation mode" : "Live cluster"}
      </span>
      {h?.kill_switch && <span className="rounded border border-red-700 bg-red-900/40 px-2 py-0.5 text-[11px] font-bold uppercase text-red-300">Kill switch engaged</span>}
      {h && !h.autonomous_response && <StatusPill status="alerted" />}
      <div className="ml-auto flex items-center gap-4 text-xs">
        <label className="flex items-center gap-2 text-slate-500">
          Cluster
          <select className="input py-1" value={clusterId} onChange={(e) => setClusterId(e.target.value)} aria-label="Cluster">
            {(clusters.length ? clusters : [clusterId]).map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </label>
        <span className="flex items-center gap-1.5 text-slate-500" title="Server-sent events stream">
          <span className={`h-2 w-2 rounded-full ${connected ? "bg-emerald-400" : "bg-slate-600"}`} />
          {connected ? "Live" : "Offline"}
        </span>
        {health.error && <span className="text-red-400">API unreachable</span>}
      </div>
    </header>
  );
}

function Shell() {
  const health = useApi(() => api.get("/health"), []);
  const [clusterId, setClusterId] = useState("cluster-01");
  const groups = Array.from(new Set(NAV.map((n) => n.group)));
  return (
    <ClusterContext.Provider value={{ clusterId, setClusterId, clusters: health.data?.clusters ?? [] }}>
      <div className="flex min-h-screen">
        <aside className="hidden w-[300px] shrink-0 border-r border-ink-700 md:block">
          <div className="border-b border-ink-700 px-8 py-7">
            <div className="text-[28px] font-bold leading-none tracking-tight text-white">Security Fabric</div>
          </div>
          <nav className="px-4 py-8" aria-label="Main">
            {groups.map((g) => (
              <div key={g} className="mb-8">
                <div className="px-4 pb-3 text-[12px] font-semibold uppercase tracking-[0.16em] text-slate-500">{g}</div>
                {NAV.filter((n) => n.group === g).map((n) => (
                  <NavLink
                    key={n.path}
                    to={n.path}
                    end={n.path === "/"}
                    aria-label={n.label}
                    className={({ isActive }) =>
                      `mb-1 flex items-center gap-4 rounded-lg px-4 py-3 text-[16px] transition-colors ${isActive ? "bg-[#161a22] font-semibold text-white" : "text-slate-400 hover:bg-ink-800 hover:text-slate-200"}`
                    }
                  >
                    <span aria-hidden="true" className="font-mono text-[12px] text-slate-500">{n.num}</span>
                    <span>{n.label}</span>
                  </NavLink>
                ))}
              </div>
            ))}
          </nav>
        </aside>
        <div className="min-w-0 flex-1">
          <TopBar />
          <nav className="flex gap-2 overflow-x-auto border-b border-ink-700 px-3 py-2 md:hidden" aria-label="Mobile">
            {NAV.map((n) => (
              <NavLink key={n.path} to={n.path} end={n.path === "/"} className={({ isActive }) => `whitespace-nowrap rounded px-2 py-1 text-xs ${isActive ? "bg-[#161a22] text-white" : "text-slate-400"}`}>
                {n.label}
              </NavLink>
            ))}
          </nav>
          <main className="mx-auto max-w-[1500px] px-10 py-12">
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
