import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { EmptyState, ErrorState, IntegrationBadge, RiskMeter, SeverityBadge, Stat } from "../components/ui";
import { api, ApiError, setApiKey } from "../services/api";
import { ms, pct, riskColor, seconds } from "../utils/format";
import { mockApi } from "./helpers";

describe("api client", () => {
  it("parses backend error envelopes", async () => {
    mockApi({ "/x": new Response(JSON.stringify({ error: { code: "conflict", message: "twin found conflicts" } }), { status: 409 }) });
    await expect(api.get("/x")).rejects.toMatchObject({ status: 409, code: "conflict", message: "twin found conflicts" });
  });

  it("reads FastAPI detail errors", async () => {
    mockApi({ "/x": new Response(JSON.stringify({ detail: "requires role admin" }), { status: 403 }) });
    await expect(api.post("/x")).rejects.toMatchObject({ status: 403, message: "requires role admin" });
  });

  it("turns network failures into a readable error", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("x"); }));
    const e = await api.get("/x").catch((err) => err);
    expect(e).toBeInstanceOf(ApiError);
    expect(e.message).toMatch(/cannot reach/i);
  });

  it("sends the API key header when set", async () => {
    const m = mockApi({ "/x": { ok: true } });
    setApiKey("k1");
    await api.get("/x");
    setApiKey(null);
    const init = (m.fn.mock.calls[0] as any[])[1];
    expect(init.headers["x-api-key"]).toBe("k1");
  });
});

describe("components", () => {
  it("renders severity and integration status labels", () => {
    render(<><SeverityBadge severity="critical" /><IntegrationBadge status="implemented_untested" /></>);
    expect(screen.getByTestId("severity")).toHaveTextContent("critical");
    expect(screen.getByText("Implemented, not tested live")).toBeInTheDocument();
  });

  it("empty and error states", async () => {
    const retry = vi.fn();
    render(<><EmptyState title="Nothing here" hint="try later" /><ErrorState error={new Error("bad")} onRetry={retry} /></>);
    expect(screen.getByText("Nothing here")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retry).toHaveBeenCalled();
  });

  it("stat and risk meter", () => {
    render(<><Stat label="Active threats" value={3} /><RiskMeter score={71.25} /></>);
    expect(screen.getByText("Active threats")).toBeInTheDocument();
    expect(screen.getByText("71.3 / 100")).toBeInTheDocument();
  });
});

describe("formatting", () => {
  it("handles missing values without inventing numbers", () => {
    expect(seconds(null)).toBe("n/a");
    expect(pct(undefined)).toBe("n/a");
    expect(ms(undefined)).toBe("n/a");
    expect(seconds(0.004)).toBe("4 ms");
    expect(pct(0.5)).toBe("50%");
    expect(riskColor(80)).not.toBe(riskColor(10));
  });
});
