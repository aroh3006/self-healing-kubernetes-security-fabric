export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const BASE = "/api/v1";
let apiKey: string | null = null;
try {
  apiKey = localStorage.getItem("shf_api_key");
} catch {
  apiKey = null;
}

export function setApiKey(key: string | null) {
  apiKey = key;
  try {
    if (key) localStorage.setItem("shf_api_key", key);
    else localStorage.removeItem("shf_api_key");
  } catch {
    /* storage can be unavailable */
  }
}

export function streamUrl(): string {
  return apiKey ? `${BASE}/stream?api_key=${encodeURIComponent(apiKey)}` : `${BASE}/stream`;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (apiKey) headers["x-api-key"] = apiKey;
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    throw new ApiError(0, "network", "Cannot reach the backend API. Is it running on port 8000?");
  }
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!res.ok) {
    const err = data?.error;
    const detail = typeof data?.detail === "string" ? data.detail : undefined;
    throw new ApiError(res.status, err?.code ?? "http_error", err?.message ?? detail ?? `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  get: <T = any>(path: string) => request<T>("GET", path),
  post: <T = any>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  patch: <T = any>(path: string, body: unknown) => request<T>("PATCH", path, body),
};
