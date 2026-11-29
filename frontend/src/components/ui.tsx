import { ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { eyebrowFor } from "../utils/nav";
import { ApiError } from "../services/api";
import { SEV_COLOR, STATUS_COLOR, riskColor } from "../utils/format";

export function Card({ title, right, children, className = "" }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={className}>
      {(title || right) && (
        <header className="mb-3 flex items-center justify-between gap-3">
          <h3 className="section-label">{title}</h3>
          {right}
        </header>
      )}
      <div className="card p-5">{children}</div>
    </section>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const c = SEV_COLOR[severity] ?? "#94a3b8";
  return (
    <span data-testid="severity" className="inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase" style={{ color: c, borderColor: c + "66", background: c + "1a" }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: c }} />
      {severity}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const cls = STATUS_COLOR[status] ?? "text-slate-300 border-ink-600 bg-ink-700/50";
  return <span className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-medium ${cls}`}>{status.replace(/_/g, " ")}</span>;
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div role="status" className="flex items-center gap-2 p-6 text-sm text-slate-400">
      <span className="h-3 w-3 animate-spin rounded-full border-2 border-slate-400 border-t-transparent" />
      {label}...
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: ApiError | Error; onRetry?: () => void }) {
  return (
    <div role="alert" className="rounded-lg border border-red-900 bg-red-950/40 p-4 text-sm text-red-200">
      <div className="font-semibold">Something went wrong</div>
      <div className="mt-1 text-red-300/90">{error.message}</div>
      {onRetry && (
        <button className="btn mt-3" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed border-ink-600 p-8 text-center">
      <div className="text-sm font-medium text-slate-300">{title}</div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

export function Stat({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: string }) {
  return (
    <div className="card p-5">
      <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-2 text-[28px] font-semibold leading-none tracking-tight tabular-nums text-white" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      {sub && <div className="mt-2 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}

export function RiskMeter({ score }: { score: number }) {
  const c = riskColor(score);
  return (
    <div>
      <div className="h-2 w-full overflow-hidden rounded bg-ink-700">
        <div className="h-full rounded" style={{ width: `${Math.min(100, score)}%`, background: c }} />
      </div>
      <div className="mt-1 text-xs text-slate-400">{score.toFixed(1)} / 100</div>
    </div>
  );
}

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] border-collapse">
        <thead className="border-b border-ink-700">
          <tr>
            {head.map((h) => (
              <th key={h} className="th">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-ink-700/60">{children}</tbody>
      </table>
    </div>
  );
}

const STATUS_BADGE: Record<string, [string, string]> = {
  implemented_tested: ["Implemented and tested", "text-emerald-300 border-emerald-800 bg-emerald-900/30"],
  implemented_untested: ["Implemented, not tested live", "text-sky-300 border-sky-800 bg-sky-900/30"],
  simulated: ["Simulated", "text-amber-300 border-amber-800 bg-amber-900/30"],
  planned: ["Planned", "text-slate-300 border-ink-600 bg-ink-700/50"],
};

export function IntegrationBadge({ status }: { status: string }) {
  const [label, cls] = STATUS_BADGE[status] ?? [status, ""];
  return <span className={`inline-block whitespace-nowrap rounded border px-1.5 py-0.5 text-[11px] font-medium ${cls}`}>{label}</span>;
}

export function Timeline({ items }: { items: { ts: string; phase: string; message: string }[] }) {
  return (
    <ol className="relative ml-2 border-l border-ink-600">
      {items.map((t, i) => (
        <li key={i} className="mb-3 ml-4">
          <span className="absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full border border-slate-500 bg-ink-900" />
          <div className="flex items-baseline gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">{t.phase}</span>
            <span className="font-mono text-[11px] text-slate-500">{new Date(t.ts).toLocaleTimeString([], { hour12: false })}</span>
          </div>
          <div className="text-sm text-slate-300">{t.message}</div>
        </li>
      ))}
    </ol>
  );
}

export function PageHeader({ title, subtitle, right }: { title: string; subtitle?: string; right?: ReactNode }) {
  const { pathname } = useLocation();
  const eyebrow = eyebrowFor(pathname);
  return (
    <div className="mb-10 flex flex-wrap items-end justify-between gap-4 border-b border-ink-700 pb-8">
      <div>
        {eyebrow && <div className="mb-3 text-[12px] font-semibold uppercase tracking-[0.16em] text-slate-500">{eyebrow}</div>}
        <h1 className="text-[40px] font-semibold leading-[1.1] tracking-tight text-white">{title}</h1>
        {subtitle && <p className="mt-3 max-w-3xl text-[17px] leading-relaxed text-slate-400">{subtitle}</p>}
      </div>
      {right}
    </div>
  );
}

export function Checks({ checks }: { checks: { name: string; ok: boolean; detail?: any }[] }) {
  return (
    <ul className="space-y-1">
      {checks.map((c, i) => (
        <li key={i} className="flex items-center gap-2 text-sm">
          <span className={c.ok ? "text-emerald-400" : "text-red-400"}>{c.ok ? "PASS" : "FAIL"}</span>
          <span className="font-mono text-xs text-slate-300">{c.name}</span>
        </li>
      ))}
    </ul>
  );
}

export function Async<T>({ state, children, empty }: { state: { data: T | null; loading: boolean; error: ApiError | null; reload: () => void }; children: (d: T) => ReactNode; empty?: (d: T) => boolean | ReactNode }) {
  if (state.error) return <ErrorState error={state.error} onRetry={state.reload} />;
  if (state.loading && state.data === null) return <Loading />;
  if (state.data === null) return null;
  return <>{children(state.data)}</>;
}
