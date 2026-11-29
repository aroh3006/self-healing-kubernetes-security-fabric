import { useState } from "react";
import { Async, Card, EmptyState, PageHeader, StatusPill, Table } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { api } from "../services/api";
import { dateTime } from "../utils/format";

export default function AuditLogs() {
  const audit = useApi(() => api.get("/audit?limit=200"), [], ["audit", "reset"]);
  const [verify, setVerify] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const check = async () => { setBusy(true); try { setVerify(await api.get("/audit/verify")); } finally { setBusy(false); } };
  return (
    <>
      <PageHeader title="Audit Logs" subtitle="Append-only trail. Each record includes the hash of the previous one so edits and deletions are detectable. This is tamper evidence, not a cryptographic immutability guarantee."
        right={<button className="btn btn-primary" onClick={check} disabled={busy}>Verify hash chain</button>} />
      {verify && (
        <div role="status" className={`mb-4 rounded border p-3 text-sm ${verify.valid ? "border-emerald-800 bg-emerald-900/20 text-emerald-200" : "border-red-800 bg-red-900/30 text-red-200"}`}>
          {verify.valid ? `Chain intact: ${verify.checked} records verified.` : `Chain broken at record ${verify.first_bad_seq}: ${verify.reason}.`}
        </div>
      )}
      <Card>
        <Async state={audit}>
          {(d: any) => d.records.length === 0 ? <EmptyState title="No audit records" /> : (
            <>
              <div className="mb-2 text-xs text-slate-500">{d.total} records, newest first</div>
              <Table head={["#", "Time", "Actor", "Action", "Resource", "Result", "Verification"]}>
                {d.records.map((r: any) => (
                  <tr key={r.seq}>
                    <td className="td font-mono text-xs text-slate-500">{r.seq}</td><td className="td font-mono text-[11px]">{dateTime(r.ts)}</td><td className="td text-xs">{r.actor}</td>
                    <td className="td font-mono text-xs">{r.action}</td><td className="td font-mono text-[11px] break-all">{r.resource}</td><td className="td"><StatusPill status={r.result} /></td>
                    <td className="td text-[11px] text-slate-400">{r.verification}</td>
                  </tr>
                ))}
              </Table>
            </>
          )}
        </Async>
      </Card>
    </>
  );
}
