import { ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { eyebrowFor } from "../utils/nav";
import { ApiError } from "../services/api";
import { SEV_COLOR, STATUS_COLOR, riskColor } from "../utils/format";

export function Card({ title, right, children, className = "" }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card flex flex-col p-5 ${className}`}>
      {(title || right) && (
        <header className="mb-4 flex items-start justify-between gap-3">
          <h3 className="section-label">{title}</h3>
          {right}
        </header>
      )}
      <div className="min-h-0 flex-1">{children}</div>
    </section>
  );
}

/** A bento tile. Use `tone` for the slate blue or sand variants. */
export function Tile({ label, children, footer, tone = "dark", className = "", right }: { label?: ReactNode; children?: ReactNode; footer?: ReactNode; tone?: "dark" | "blue" | "sand"; className?: string; right?: ReactNode }) {
  const bg = tone === "blue" ? "tile-blue" : tone === "sand" ? "tile-sand" : "card";
  return (
    <section className={`${bg} flex flex-col justify-between p-5 ${className}`}>
      <div className="flex items-start justify-between gap-3">
        <h3 className={`section-label ${tone === "sand" ? "!text-ink-800" : ""}`}>{label}</h3>
        {right}
      </div>
      <div>{children}</div>
      {footer && <div className="mt-3 border-t border-white/10 pt-2 text-[11px] uppercase tracking-wider">{footer}</div>}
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
      <span className="h-3 w-3 animate-spin rounded-full border-2 border-accent border-t-transparent" />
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

export function Stat({ label, value, of, sub, tone, variant = "dark" }: { label: string; value: ReactNode; of?: ReactNode; sub?: ReactNode; tone?: string; variant?: "dark" | "blue" | "sand" }) {
  return (
    <Tile label={label} tone={variant} className="h-full min-h-[120px]">
      <div className="flex items-end justify-between gap-3">
        <div className="text-[44px] font-normal leading-none tabular-nums text-cream" style={tone ? { color: tone } : undefined}>{value}</div>
        {of !== undefined && <div className="pb-1 text-[13px] opacity-80">/ {of}</div>}
      </div>
      {sub && <div className="mt-2 text-[11px] uppercase tracking-wider opacity-70">{sub}</div>}
    </Tile>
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
    <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
      <div>
        {eyebrow && <div className="micro mb-2 text-accent">{eyebrow}</div>}
        <h1 className="text-[28px] font-normal uppercase leading-tight tracking-[0.04em] text-cream">{title}</h1>
        {subtitle && <p className="mt-2 max-w-3xl text-[13px] leading-relaxed text-slate-400">{subtitle}</p>}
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
