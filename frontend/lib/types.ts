export type TargetType =
  | "username"
  | "email"
  | "domain"
  | "ip"
  | "url"
  | "wallet"
  | "phone"
  | "company_query"
  | "file"
  | "unknown";

export interface ModuleInfo {
  id: string;
  name: string;
  category: string;
  description?: string;
  target_types?: string[];
  requires_key?: boolean;
  configured?: boolean;
  available?: boolean;
  active?: boolean;
  status?: string;
  reason?: string;
}

export interface ModuleRun {
  id?: string | number;
  module?: string;
  module_id?: string;
  name?: string;
  status: string;
  reason?: string | null;
  error?: string | null;
  message?: string | null;
  result_count?: number;
  results_count?: number;
  started_at?: string | null;
  finished_at?: string | null;
  duration_ms?: number | null;
}

export interface Entity {
  id?: string | number;
  type: string;
  value: string;
  label?: string | null;
  url?: string | null;
  module?: string | null;
  source?: string | null;
  tool?: string | null;
  confidence?: number | string | null;
  severity?: string | null;
  relation?: string | null;
  metadata?: Record<string, unknown> | null;
  lat?: number | null;
  lng?: number | null;
  ip?: string | null;
  asn?: string | null;
  country?: string | null;
  city?: string | null;
}

export interface ScanSummary {
  id: string;
  target: string;
  target_type?: string;
  status: string;
  score?: number | { score?: number; value?: number } | null;
  created_at?: string;
  updated_at?: string;
  entity_count?: number;
  entities_count?: number;
}

export interface ScanDetail extends ScanSummary {
  modules: ModuleRun[];
  entities: Entity[];
}

export interface MapPoint {
  id?: string | number;
  lat: number;
  lng: number;
  ip?: string;
  value?: string;
  label?: string;
  asn?: string;
  tool?: string;
  module?: string;
  type?: string;
  country?: string;
  city?: string;
  url?: string;
  address?: string;
  phone?: string;
  website?: string;
  category?: string;
  opportunity_score?: number | null;
}

export interface GraphNodeInput {
  id: string;
  label?: string;
  type?: string;
  value?: string;
  module?: string;
  source?: string;
  x?: number;
  y?: number;
  position?: { x: number; y: number };
  data?: Record<string, unknown>;
}

export interface GraphEdgeInput {
  id?: string;
  source: string;
  target: string;
  label?: string;
  relation?: string;
}

export interface GraphData {
  nodes: GraphNodeInput[];
  edges: GraphEdgeInput[];
}

export interface CreateScanPayload {
  target: string;
  modules: string[];
  authorized: boolean;
  active_authorized: boolean;
  geolocate: boolean;
  force_refresh: boolean;
}
