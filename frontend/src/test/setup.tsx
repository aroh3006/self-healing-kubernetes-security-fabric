import "@testing-library/jest-dom/vitest";
import React from "react";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  listeners: Record<string, ((e: MessageEvent) => void)[]> = {};
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(t: string, fn: (e: MessageEvent) => void) {
    (this.listeners[t] ??= []).push(fn);
  }
  removeEventListener(t: string, fn: (e: MessageEvent) => void) {
    this.listeners[t] = (this.listeners[t] ?? []).filter((f) => f !== fn);
  }
  emit(t: string, data: unknown) {
    (this.listeners[t] ?? []).forEach((f) => f({ data: JSON.stringify(data) } as MessageEvent));
  }
  close() {}
}
(globalThis as any).EventSource = FakeEventSource;

// jsdom has no layout. Recharts needs a size.
(globalThis as any).ResizeObserver = class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

vi.mock("recharts", async (orig) => {
  const mod: any = await orig();
  return { ...mod, ResponsiveContainer: ({ children }: any) => <div style={{ width: 400, height: 200 }}>{typeof children === "function" ? null : children}</div> };
});
