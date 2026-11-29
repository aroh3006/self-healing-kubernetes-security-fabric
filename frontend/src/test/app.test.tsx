import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import App, { NAV } from "../App";
import { HEALTH, METRICS, ZERO_METRICS, mockApi } from "./helpers";

vi.mock("cytoscape", () => {
  const core = () => ({ on: vi.fn(), destroy: vi.fn(), batch: (f: () => void) => f(), nodes: () => ({ forEach: vi.fn() }), edges: () => ({ forEach: vi.fn() }),
    elements: () => ({ removeClass: vi.fn() }) });
  return { default: vi.fn(core) };
});

function go(path: string) {
  window.history.pushState({}, "", path);
  return render(<App />);
}

describe("navigation and shell", () => {
  it("lists all 13 sections", async () => {
    mockApi({ "/health": HEALTH, "/metrics": METRICS, "/incidents": [] });
    go("/");
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(NAV).toHaveLength(13);
    for (const item of NAV) expect(within(nav).getByRole("link", { name: item.label })).toBeInTheDocument();
  });

  it("shows the simulation mode indicator from the backend", async () => {
    mockApi({ "/health": HEALTH, "/metrics": METRICS, "/incidents": [] });
    go("/");
    await waitFor(() => expect(screen.getByTestId("mode-badge")).toHaveTextContent(/simulation mode/i));
  });

  it("shows a live cluster indicator when the backend is in real mode", async () => {
    mockApi({ "/health": { ...HEALTH, mode: "real" }, "/metrics": METRICS, "/incidents": [] });
    go("/");
    await waitFor(() => expect(screen.getByTestId("mode-badge")).toHaveTextContent(/live cluster/i));
  });

  it("navigates between pages", async () => {
    mockApi({ "/health": HEALTH, "/metrics": METRICS, "/incidents": [], "/capabilities": { integrations: [] }, "/secrets/providers": [] });
    go("/");
    await userEvent.click(within(screen.getByRole("navigation", { name: "Main" })).getByRole("link", { name: "Integrations" }));
    expect(await screen.findByRole("heading", { name: "Integrations" })).toBeInTheDocument();
  });

  it("flags the kill switch in the top bar", async () => {
    mockApi({ "/health": { ...HEALTH, kill_switch: true }, "/metrics": METRICS, "/incidents": [] });
    go("/");
    expect(await screen.findByText(/kill switch engaged/i)).toBeInTheDocument();
  });
});

describe("overview page", () => {
  it("renders backend metrics", async () => {
    mockApi({ "/health": HEALTH, "/metrics": METRICS, "/incidents": [] });
    go("/");
    expect(await screen.findByText("Response success rate")).toBeInTheDocument();
    expect(await screen.findByText("100%")).toBeInTheDocument();
    expect(screen.getByText("Recovery operations")).toBeInTheDocument();
    expect(screen.queryByText(/no events have been ingested/i)).not.toBeInTheDocument();
  });

  it("shows an empty state instead of invented numbers when nothing happened", async () => {
    mockApi({ "/health": HEALTH, "/metrics": ZERO_METRICS, "/incidents": [] });
    go("/");
    expect(await screen.findByText(/no events have been ingested/i)).toBeInTheDocument();
    expect(screen.getAllByText("n/a").length).toBeGreaterThan(0);
  });

  it("shows an error state with retry when the API fails", async () => {
    let fail = true;
    mockApi({
      "/health": HEALTH, "/incidents": [],
      "/metrics": () => (fail ? new Response(JSON.stringify({ error: { code: "internal_error", message: "boom" } }), { status: 500 }) : METRICS),
    });
    go("/");
    expect(await screen.findByRole("alert")).toHaveTextContent("boom");
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.getByText("Response success rate")).toBeInTheDocument());
  });

  it("reports an unreachable backend", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("failed"); }));
    go("/");
    expect(await screen.findByRole("alert")).toHaveTextContent(/cannot reach the backend/i);
  });
});
