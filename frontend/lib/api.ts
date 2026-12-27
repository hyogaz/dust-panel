import type {
  CreateScanPayload,
  GraphData,
  MapPoint,
  ModuleInfo,
  ScanDetail,
  ScanSummary,
} from "./types";

export const API_URL = (
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"
).replace(/\/+$/, "");

const TOKEN_KEY = "dust_panel_jwt";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string): void {
  window.sessionStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  if (typeof window !== "undefined") {
    window.sessionStorage.removeItem(TOKEN_KEY);
  }
}

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function errorMessage(payload: unknown, fallback: string): string {
  if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    const detail = record.detail ?? record.message ?? record.error;
    if (typeof detail === "string" && detail.trim()) return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map((item) => {
          if (item && typeof item === "object") {
            const msg = (item as Record<string, unknown>).msg;
            return typeof msg === "string" ? msg : null;
          }
          return typeof item === "string" ? item : null;
        })
        .filter(Boolean);
      if (messages.length) return messages.join(" · ");
    }
  }
  return fallback;
}

async function parseResponse(response: Response): Promise<unknown> {
  if (response.status === 204) return null;
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {},
  options: { auth?: boolean } = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  const isFormData =
    typeof FormData !== "undefined" && init.body instanceof FormData;

  if (!isFormData && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  headers.set("Accept", "application/json");

  if (options.auth !== false) {
    const token = getToken();
    if (token) headers.set("Authorization", `Bearer ${token}`);
  }

  let response: Response;
  try {
    response = await fetch(`${API_URL}${path}`, { ...init, headers });
  } catch {
    throw new ApiError(
      `Não foi possível falar com a API em ${API_URL}. Verifique se o backend está no ar.`,
      0,
    );
  }

  const payload = await parseResponse(response);
  if (!response.ok) {
    if (response.status === 401 && options.auth !== false) {
      clearToken();
      if (typeof window !== "undefined" && window.location.pathname !== "/login") {
        window.location.assign("/login");
      }
    }
    throw new ApiError(
      errorMessage(payload, `A API respondeu ${response.status}.`),
      response.status,
    );
  }
  return payload as T;
}

export async function login(username: string, password: string): Promise<void> {
  const payload = await apiFetch<Record<string, unknown>>(
    "/api/login",
    {
      method: "POST",
      body: JSON.stringify({ username, password }),
    },
    { auth: false },
  );
  const token = payload.access_token ?? payload.token ?? payload.jwt;
  if (typeof token !== "string" || !token) {
    throw new ApiError("A API não retornou um JWT válido.", 502);
  }
  setToken(token);
}

function asArray<T>(payload: unknown, keys: string[]): T[] {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === "object") {
    const record = payload as Record<string, unknown>;
    for (const key of keys) {
      if (Array.isArray(record[key])) return record[key] as T[];
    }
  }
  return [];
}

export async function fetchModules(): Promise<ModuleInfo[]> {
  const payload = await apiFetch<unknown>("/api/modules");
  return asArray<ModuleInfo>(payload, ["modules", "items", "results"]);
}

export async function fetchScans(): Promise<ScanSummary[]> {
  const payload = await apiFetch<unknown>("/api/scans");
  return asArray<ScanSummary>(payload, ["scans", "items", "results"]).map(
    normalizeScanSummary,
  );
}

function normalizeScanSummary(scan: ScanSummary): ScanSummary {
  return { ...scan, id: String(scan.id) };
}

export function normalizeScanDetail(payload: unknown): ScanDetail {
  const root =
    payload && typeof payload === "object"
      ? (payload as Record<string, unknown>)
      : {};
  const scan =
    root.scan && typeof root.scan === "object"
      ? (root.scan as Record<string, unknown>)
      : root;
  const modules = asArray<ScanDetail["modules"][number]>(
    root.modules ?? scan.modules,
    ["modules", "items"],
  );
  const entities = asArray<ScanDetail["entities"][number]>(
    root.entities ?? scan.entities ?? root.results,
    ["entities", "results", "items"],
  );

  return {
    ...(scan as unknown as ScanSummary),
    id: String(scan.id ?? root.id ?? ""),
    target: String(scan.target ?? root.target ?? ""),
    target_type: String(scan.target_type ?? root.target_type ?? "unknown"),
    status: String(scan.status ?? root.status ?? "unknown"),
    score: (scan.score ?? root.score ?? null) as ScanDetail["score"],
    created_at: (scan.created_at ?? root.created_at) as string | undefined,
    updated_at: (scan.updated_at ?? root.updated_at) as string | undefined,
    modules,
    entities,
  };
}

export async function createScan(
  payload: CreateScanPayload,
): Promise<ScanDetail> {
  const response = await apiFetch<unknown>("/api/scans", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  const detail = normalizeScanDetail(response);
  if (detail.id && detail.target) return detail;

  const root =
    response && typeof response === "object"
      ? (response as Record<string, unknown>)
      : {};
  const id = root.id ?? root.scan_id;
  if (id === undefined || id === null) {
    throw new ApiError("A API criou o scan, mas não retornou o ID.", 502);
  }
  return fetchScan(String(id));
}

export async function fetchScan(id: string): Promise<ScanDetail> {
  const payload = await apiFetch<unknown>(
    `/api/scans/${encodeURIComponent(id)}`,
  );
  return normalizeScanDetail(payload);
}

export async function fetchMap(id: string): Promise<MapPoint[]> {
  const payload = await apiFetch<unknown>(
    `/api/scans/${encodeURIComponent(id)}/map`,
  );
  return asArray<MapPoint>(payload, ["points", "markers", "items"]).filter(
    (point) => Number.isFinite(point.lat) && Number.isFinite(point.lng),
  );
}

export async function fetchGraph(id: string): Promise<GraphData> {
  const payload = await apiFetch<unknown>(
    `/api/scans/${encodeURIComponent(id)}/graph`,
  );
  const root =
    payload && typeof payload === "object"
      ? (payload as Record<string, unknown>)
      : {};
  return {
    nodes: asArray(root.nodes, ["nodes"]),
    edges: asArray(root.edges, ["edges"]),
  };
}

export async function deleteScan(id: string): Promise<void> {
  await apiFetch(`/api/scans/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function uploadExif(file: File): Promise<ScanDetail> {
  const form = new FormData();
  form.append("file", file);
  form.append("authorized", "true");
  const payload = await apiFetch<unknown>("/api/exif", {
    method: "POST",
    body: form,
  });
  const detail = normalizeScanDetail(payload);
  if (detail.id && detail.target) return detail;
  const root =
    payload && typeof payload === "object"
      ? (payload as Record<string, unknown>)
      : {};
  const id = root.id ?? root.scan_id;
  if (id === undefined || id === null) {
    throw new ApiError("A API processou o arquivo, mas não retornou o ID.", 502);
  }
  return fetchScan(String(id));
}

export function scoreValue(
  score: ScanSummary["score"],
): number | null {
  if (typeof score === "number" && Number.isFinite(score)) {
    return Math.max(0, Math.min(100, Math.round(score)));
  }
  if (score && typeof score === "object") {
    const value = score.score ?? score.value;
    if (typeof value === "number" && Number.isFinite(value)) {
      return Math.max(0, Math.min(100, Math.round(value)));
    }
  }
  return null;
}
