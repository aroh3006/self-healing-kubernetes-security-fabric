import { Async, Card, EmptyState, PageHeader, SeverityBadge, StatusPill, Table } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { useLive } from "../hooks/useLive";
import { api } from "../services/api";
import { timeShort } from "../utils/format";

export default function LiveThreats() {
  const threats = useApi(() => api.get("/threats"), [], ["detection", "incident", "reset"]);
  const { messages, connected } = useLive();
  const stream = messages.filter((m) => m.topic === "event").slice(0, 25);

  const markFp = async (id: string) => {
    await api.post(`/detections/${id}/false-positive`);
    threats.reload();
  };

  return (
    <>
      <PageHeader title="Live Threats" subtitle="Open detections with the rule that fired, the confidence and the recommended action. The stream below shows events as the backend receives them." />
      <div className="grid gap-5 xl:grid-cols-[1fr_340px]">
        <Card title="Open detections">
          <Async state={threats}>
            {(list: any[]) => list.length === 0 ? (
              <EmptyState title="No open detections" hint="Ingest events through the API or run a scenario in the Attack Simulator." />
            ) : (
              <Table head={["Time", "Severity", "Workload", "Rule", "Confidence", "Recommended", "Incident", ""]}>
                {list.map((d) => (
                  <tr key={d.detection_id}>
                    <td className="td font-mono text-xs">{timeShort(d.created_at)}</td>
                    <td className="td"><SeverityBadge severity={d.severity} /></td>
                    <td className="td font-mono text-xs">{d.namespace}/{d.pod || d.target?.name || "-"}</td>
                    <td className="td">
                      <div className="text-sm text-slate-200">{d.rule_name}</div>
                      <div className="text-[11px] text-slate-500">{d.rule_id} {d.mitre && `/ ${d.mitre}`}{d.occurrences > 1 && ` / x${d.occurrences}`}</div>
                      <ul className="mt-1 list-disc pl-4 text-[11px] text-slate-400">{d.reasons.map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
                    </td>
                    <td className="td tabular-nums">{Math.round(d.confidence * 100)}%</td>
                    <td className="td font-mono text-xs">{d.recommended_action}</td>
                    <td className="td">{d.incident_status ? <StatusPill status={d.incident_status} /> : "n/a"}</td>
                    <td className="td"><button className="btn" onClick={() => markFp(d.detection_id)}>False positive</button></td>
                  </tr>
                ))}
              </Table>
            )}
          </Async>
        </Card>
        <Card title="Event stream" right={<span className={`text-[11px] ${connected ? "text-emerald-400" : "text-slate-500"}`}>{connected ? "connected" : "offline"}</span>}>
          {stream.length === 0 ? <EmptyState title="Waiting for events" hint="Only events received while this page is open appear here." /> : (
            <ul className="max-h-[520px] space-y-1.5 overflow-auto font-mono text-[11px]">
              {stream.map((m, i) => (
                <li key={i} className="rounded border border-ink-700 bg-ink-900 px-2 py-1">
                  <span className="text-slate-500">{timeShort(new Date(m.at).toISOString())}</span> <span className="text-accent">{m.data.event_type}</span>{" "}
                  <span className="text-slate-300">{m.data.namespace}/{m.data.pod || "-"}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}
