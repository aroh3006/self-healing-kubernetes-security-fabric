import { useState } from "react";
import { useCluster } from "../App";
import { Async, Card, PageHeader, StatusPill, Table } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";

const TABS = ["Namespaces", "Nodes", "Pods", "Services", "Deployments", "Identities", "Secrets", "Network policies"] as const;
type Tab = (typeof TABS)[number];

export default function ClusterExplorer() {
  const { clusterId } = useCluster();
  const [tab, setTab] = useState<Tab>("Pods");
  const res = useApi(() => api.get(`/resources?cluster_id=${clusterId}`), [clusterId], ["response", "incident", "reset"]);
  return (
    <>
      <PageHeader title="Cluster Explorer" subtitle="Live view of the resource model. Secrets show metadata only, values are never exposed." />
      <div className="mb-4 flex flex-wrap gap-1.5" role="tablist">
        {TABS.map((t) => <button key={t} role="tab" aria-selected={tab === t} className={`btn ${tab === t ? "btn-primary" : ""}`} onClick={() => setTab(t)}>{t}</button>)}
      </div>
      <Async state={res}>
        {(r: any) => (
          <Card title={`${clusterId} / ${tab}`} right={<span className="text-xs text-slate-500">{r.cluster.kind}</span>}>
            {tab === "Namespaces" && <Table head={["Name", "Criticality", "Isolated"]}>{r.namespaces.map((n: any) => <tr key={n.name}><td className="td font-mono text-xs">{n.name}</td><td className="td">{n.criticality}</td><td className="td">{n.isolated ? <StatusPill status="blocked" /> : "no"}</td></tr>)}</Table>}
            {tab === "Nodes" && <Table head={["Node", "Pods"]}>{r.nodes.map((n: any) => <tr key={n.name}><td className="td font-mono text-xs">{n.name}</td><td className="td">{r.pods.filter((p: any) => p.node === n.name).length}</td></tr>)}</Table>}
            {tab === "Pods" && (
              <Table head={["Pod", "Namespace", "Node", "State", "Image", "Identity"]}>
                {r.pods.map((p: any) => (
                  <tr key={p.name}>
                    <td className="td font-mono text-xs">{p.name}</td><td className="td text-xs">{p.namespace}</td><td className="td text-xs">{p.node}</td>
                    <td className="td">{p.quarantined ? <StatusPill status="blocked" /> : <StatusPill status={p.ready ? "succeeded" : "failed"} />} {p.quarantined && <span className="text-[11px] text-orange-300">quarantined</span>}{p.containers.some((c: any) => c.privileged) && <span className="ml-1 text-[11px] text-red-400">privileged</span>}</td>
                    <td className="td font-mono text-[11px]">{p.containers[0]?.image}</td><td className="td text-xs">{p.service_account}</td>
                  </tr>
                ))}
              </Table>
            )}
            {tab === "Services" && <Table head={["Service", "Exposure", "Selector", "Endpoints"]}>{r.services.map((s: any) => <tr key={s.namespace + s.name}><td className="td font-mono text-xs">{s.namespace}/{s.name}</td><td className="td text-xs">{s.exposure}</td><td className="td font-mono text-[11px]">{JSON.stringify(s.selector)}</td><td className="td text-xs">{s.endpoints.length}</td></tr>)}</Table>}
            {tab === "Deployments" && <Table head={["Deployment", "Replicas", "Criticality", "Service account", "State"]}>{r.deployments.map((d: any) => <tr key={d.namespace + d.name}><td className="td font-mono text-xs">{d.namespace}/{d.name}</td><td className="td">{d.replicas}</td><td className="td">{d.criticality}</td><td className="td text-xs">{d.service_account}</td><td className="td">{d.suspended ? <StatusPill status="blocked" /> : "active"}</td></tr>)}</Table>}
            {tab === "Identities" && (
              <div className="space-y-5">
                <Table head={["Service account", "Permissions", "Suspended"]}>{r.service_accounts.map((a: any) => <tr key={a.namespace + a.name}><td className="td font-mono text-xs">{a.namespace}/{a.name}</td><td className="td">{a.permissions}</td><td className="td">{a.suspended ? "yes" : "no"}</td></tr>)}</Table>
                <Table head={["Binding", "Scope", "Role", "Subjects"]}>{r.role_bindings.map((b: any) => <tr key={b.name}><td className="td font-mono text-xs">{b.name}</td><td className="td text-xs">{b.namespace ?? "cluster wide"}</td><td className="td text-xs">{b.role}</td><td className="td font-mono text-[11px]">{b.subjects.map((s: string[]) => s.join("/")).join(", ")}</td></tr>)}</Table>
              </div>
            )}
            {tab === "Secrets" && <Table head={["Secret", "Version", "Exposed", "Criticality"]}>{r.secrets.map((s: any) => <tr key={s.namespace + s.name}><td className="td font-mono text-xs">{s.namespace}/{s.name}</td><td className="td">v{s.version}</td><td className="td">{s.exposed ? <StatusPill status="failed" /> : "no"}</td><td className="td">{s.criticality}</td></tr>)}</Table>}
            {tab === "Network policies" && <Table head={["Policy", "Selects", "Ingress allowed from", "Managed by"]}>{r.network_policies.map((n: any) => <tr key={n.namespace + n.name}><td className="td font-mono text-xs">{n.namespace}/{n.name}</td><td className="td font-mono text-[11px]">{JSON.stringify(n.pod_selector)}</td><td className="td font-mono text-[11px]">{n.ingress_from.map((x: any) => `${x.namespace ?? "same ns"}/${x.app ?? "*"}`).join(", ") || "nothing (deny all)"}</td><td className="td text-xs">{n.managed_by}</td></tr>)}</Table>}
          </Card>
        )}
      </Async>
    </>
  );
}
