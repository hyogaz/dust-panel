"use client";

import dynamic from "next/dynamic";
import { ChangeEvent, FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import HyogaBackdrop from "@/components/HyogaBackdrop";
import ModuleToggle from "@/components/ModuleToggle";
import ScoreGauge from "@/components/ScoreGauge";
import {
  ApiError,
  clearToken,
  createScan,
  deleteScan,
  fetchGraph,
  fetchMap,
  fetchModules,
  fetchScan,
  fetchScans,
  getToken,
  scoreValue,
  uploadExif,
} from "@/lib/api";
import { TARGET_LABELS, detectTargetType, moduleSupportsTarget } from "@/lib/target";
import type {
  Entity,
  GraphData,
  MapPoint,
  ModuleInfo,
  ModuleRun,
  ScanDetail,
  ScanSummary,
} from "@/lib/types";

const MapView = dynamic(() => import("@/components/Map"), {
  ssr: false,
  loading: () => <PanelLoading label="Carregando mapa" />,
});
const GraphView = dynamic(() => import("@/components/Graph"), {
  ssr: false,
  loading: () => <PanelLoading label="Carregando graph" />,
});

type Tab = "results" | "map" | "graph";

const RUNNING_STATUSES = new Set(["queued", "pending", "running", "in_progress", "processing"]);
const DONE_STATUSES = new Set(["completed", "complete", "done", "success", "succeeded", "cached"]);
const SKIPPED_STATUSES = new Set(["skipped", "skip", "unavailable", "not_configured"]);
const ERROR_STATUSES = new Set(["error", "failed", "failure", "timeout", "cancelled", "canceled"]);

function PanelLoading({ label }: { label: string }) {
  return (
    <div className="grid min-h-[420px] place-items-center rounded-2xl border border-ice-300/12 bg-navy-950/60">
      <div className="flex items-center gap-3 text-sm font-bold uppercase tracking-[0.18em] text-ice-200">
        <span className="spinner" aria-hidden="true" />
        {label}
      </div>
    </div>
  );
}

function normalizedStatus(status?: string): string {
  return (status || "unknown").toLowerCase().replaceAll("-", "_").replaceAll(" ", "_");
}

function statusLabel(status?: string): string {
  const normalized = normalizedStatus(status);
  const labels: Record<string, string> = {
    queued: "na fila",
    pending: "pendente",
    running: "executando",
    in_progress: "executando",
    processing: "processando",
    completed: "concluído",
    complete: "concluído",
    done: "concluído",
    success: "concluído",
    succeeded: "concluído",
    cached: "cache",
    skipped: "pulado",
    error: "erro",
    failed: "falhou",
    timeout: "timeout",
    cancelled: "cancelado",
    canceled: "cancelado",
  };
  return labels[normalized] || status || "desconhecido";
}

function StatusIcon({ status }: { status?: string }) {
  const normalized = normalizedStatus(status);
  if (RUNNING_STATUSES.has(normalized)) return <span className="spinner" aria-hidden="true" />;
  if (DONE_STATUSES.has(normalized)) {
    return (
      <span className="grid h-5 w-5 flex-none place-items-center rounded-full bg-emerald-400/15 text-emerald-300" aria-hidden="true">
        ✓
      </span>
    );
  }
  if (SKIPPED_STATUSES.has(normalized)) {
    return (
      <span className="grid h-5 w-5 flex-none place-items-center rounded-full bg-amber-300/15 font-black text-amber-200" aria-hidden="true">
        –
      </span>
    );
  }
  if (ERROR_STATUSES.has(normalized)) {
    return (
      <span className="grid h-5 w-5 flex-none place-items-center rounded-full bg-rose-400/15 font-black text-rose-300" aria-hidden="true">
        !
      </span>
    );
  }
  return <span className="h-2.5 w-2.5 flex-none rotate-45 bg-slate-500" aria-hidden="true" />;
}

function formatDate(value?: string): string {
  if (!value) return "sem data";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("pt-BR", {
    day: "2-digit",
    month: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

function moduleRunId(run: ModuleRun): string {
  return String(run.module_id || run.module || run.name || "modulo");
}

function entityModule(entity: Entity): string {
  return entity.module || entity.source || entity.tool || "fonte não informada";
}

function metaString(entity: Entity, key: string): string {
  const value = entity.metadata?.[key];
  return typeof value === "string" ? value : "";
}

function metaNumber(entity: Entity, key: string): number | null {
  const value = entity.metadata?.[key];
  return typeof value === "number" ? value : null;
}

function metaStringList(entity: Entity, key: string): string[] {
  const value = entity.metadata?.[key];
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string")
    : [];
}

function isCompany(entity: Entity): boolean {
  return entity.type === "company" || entity.type === "company_site";
}

function metadataPreview(metadata?: Record<string, unknown> | null): string | null {
  if (!metadata || !Object.keys(metadata).length) return null;
  try {
    const text = JSON.stringify(metadata, null, 2);
    return text.length > 1800 ? `${text.slice(0, 1800)}\n…` : text;
  } catch {
    return null;
  }
}

export default function DashboardPage() {
  const router = useRouter();
  const [ready, setReady] = useState(false);
  const [modules, setModules] = useState<ModuleInfo[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [target, setTarget] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [activeAuthorized, setActiveAuthorized] = useState(false);
  const [geolocate, setGeolocate] = useState(true);
  const [forceRefresh, setForceRefresh] = useState(false);
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [points, setPoints] = useState<MapPoint[]>([]);
  const [graph, setGraph] = useState<GraphData>({ nodes: [], edges: [] });
  const [history, setHistory] = useState<ScanSummary[]>([]);
  const [tab, setTab] = useState<Tab>("results");
  const [loading, setLoading] = useState(true);
  const [executing, setExecuting] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [moduleFilter, setModuleFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [exifFile, setExifFile] = useState<File | null>(null);
  const [copiedProposal, setCopiedProposal] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const targetType = useMemo(() => detectTargetType(target), [target]);
  const selectedModules = useMemo(
    () => modules.filter((module) => selected.includes(module.id)),
    [modules, selected],
  );
  const compatibleSelected = useMemo(
    () =>
      selectedModules.filter((module) =>
        moduleSupportsTarget(module.target_types, targetType),
      ),
    [selectedModules, targetType],
  );
  const activeSelected = compatibleSelected.filter((module) => module.active);
  const groupedModules = useMemo(() => {
    const groups = new Map<string, ModuleInfo[]>();
    for (const module of modules) {
      const category = module.category || "Outros";
      groups.set(category, [...(groups.get(category) || []), module]);
    }
    return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b, "pt-BR"));
  }, [modules]);

  const entityTypes = useMemo(
    () => [...new Set((scan?.entities || []).map((entity) => entity.type).filter(Boolean))].sort(),
    [scan],
  );
  const entityModules = useMemo(
    () => [...new Set((scan?.entities || []).map(entityModule))].sort(),
    [scan],
  );
  const severities = useMemo(
    () =>
      [
        ...new Set(
          (scan?.entities || [])
            .map((entity) => entity.severity)
            .filter((value): value is string => Boolean(value)),
        ),
      ].sort(),
    [scan],
  );
  const filteredEntities = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const filtered = (scan?.entities || []).filter((entity) => {
      if (typeFilter !== "all" && entity.type !== typeFilter) return false;
      if (moduleFilter !== "all" && entityModule(entity) !== moduleFilter) return false;
      if (severityFilter !== "all" && entity.severity !== severityFilter) return false;
      if (!needle) return true;
      return [entity.type, entity.value, entity.label, entityModule(entity), entity.relation]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
    // Empresas primeiro, da maior oportunidade pra menor.
    return [...filtered].sort((a, b) => {
      const scoreA = isCompany(a) ? metaNumber(a, "opportunity_score") ?? -1 : -2;
      const scoreB = isCompany(b) ? metaNumber(b, "opportunity_score") ?? -1 : -2;
      return scoreB - scoreA;
    });
  }, [moduleFilter, query, scan, severityFilter, typeFilter]);

  const progress = useMemo(() => {
    const runs = scan?.modules || [];
    const finished = runs.filter((run) => {
      const status = normalizedStatus(run.status);
      return DONE_STATUSES.has(status) || SKIPPED_STATUSES.has(status) || ERROR_STATUSES.has(status);
    }).length;
    return {
      finished,
      total: runs.length,
      percent: runs.length ? Math.round((finished / runs.length) * 100) : 0,
    };
  }, [scan]);

  const refreshHistory = useCallback(async () => {
    const scans = await fetchScans();
    setHistory(scans);
    return scans;
  }, []);

  const loadScanExtras = useCallback(async (id: string) => {
    const [mapResult, graphResult] = await Promise.allSettled([
      fetchMap(id),
      fetchGraph(id),
    ]);
    if (mapResult.status === "fulfilled") setPoints(mapResult.value);
    if (graphResult.status === "fulfilled") setGraph(graphResult.value);
  }, []);

  const loadScan = useCallback(
    async (id: string, silent = false) => {
      if (!silent) setError(null);
      const detail = await fetchScan(id);
      setScan(detail);
      setTarget(detail.target || "");
      await loadScanExtras(id);
      return detail;
    },
    [loadScanExtras],
  );

  const loadInitial = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [moduleResult, historyResult] = await Promise.allSettled([
        fetchModules(),
        fetchScans(),
      ]);

      if (moduleResult.status === "fulfilled") {
        setModules(moduleResult.value);
        setSelected(
          moduleResult.value
            .filter(
              (module) =>
                !module.active &&
                module.available !== false &&
                !(module.requires_key && module.configured === false),
            )
            .map((module) => module.id),
        );
      }
      if (historyResult.status === "fulfilled") {
        setHistory(historyResult.value);
      }

      const failures = [moduleResult, historyResult].filter(
        (result) => result.status === "rejected",
      ) as PromiseRejectedResult[];
      if (failures.length) {
        const first = failures[0].reason;
        setError(
          first instanceof ApiError
            ? first.message
            : "Não foi possível carregar os dados do painel.",
        );
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace("/login");
      return;
    }
    setReady(true);
    void loadInitial();
  }, [loadInitial, router]);

  useEffect(() => {
    if (!scan?.id || !RUNNING_STATUSES.has(normalizedStatus(scan.status))) return;
    let cancelled = false;
    const timer = window.setInterval(() => {
      void (async () => {
        try {
          const detail = await fetchScan(scan.id);
          if (cancelled) return;
          setScan(detail);
          await loadScanExtras(scan.id);
          if (!RUNNING_STATUSES.has(normalizedStatus(detail.status))) {
            await refreshHistory();
            setNotice(`Scan ${statusLabel(detail.status)}. Resultados atualizados.`);
          }
        } catch (caught) {
          if (!cancelled) {
            setError(
              caught instanceof ApiError
                ? caught.message
                : "Falha ao atualizar o progresso do scan.",
            );
          }
        }
      })();
    }, 2000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [loadScanExtras, refreshHistory, scan?.id, scan?.status]);

  function toggleModule(id: string, checked: boolean) {
    setSelected((current) =>
      checked ? [...new Set([...current, id])] : current.filter((item) => item !== id),
    );
  }

  function selectPreset(preset: "safe" | "compatible" | "none") {
    if (preset === "none") {
      setSelected([]);
      return;
    }
    setSelected(
      modules
        .filter((module) => {
          const compatible = moduleSupportsTarget(module.target_types, targetType);
          if (!compatible) return false;
          if (preset === "compatible") return true;
          return (
            !module.active &&
            module.available !== false &&
            !(module.requires_key && module.configured === false)
          );
        })
        .map((module) => module.id),
    );
  }

  async function handleExecute(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setNotice(null);

    if (!target.trim()) {
      setError("Informe um alvo: username, e-mail, domínio, IP, URL, carteira, telefone (+55…) ou empresas: padaria em Campinas.");
      return;
    }
    if (!authorized) {
      setError("Confirme que o alvo é seu ou que você tem autorização para investigá-lo.");
      return;
    }
    if (!compatibleSelected.length) {
      setError("Selecione ao menos um módulo compatível com o tipo do alvo.");
      return;
    }
    if (activeSelected.length && !activeAuthorized) {
      setError("Há módulo ativo selecionado. Confirme a autorização extra para scan ativo.");
      return;
    }

    setExecuting(true);
    try {
      const detail = await createScan({
        target: target.trim(),
        modules: compatibleSelected.map((module) => module.id),
        authorized,
        active_authorized: activeAuthorized,
        geolocate,
        force_refresh: forceRefresh,
      });
      setScan(detail);
      setTab("results");
      setTypeFilter("all");
      setModuleFilter("all");
      setSeverityFilter("all");
      await Promise.allSettled([loadScanExtras(detail.id), refreshHistory()]);
      setNotice(
        RUNNING_STATUSES.has(normalizedStatus(detail.status))
          ? "Scan criado. O progresso será atualizado automaticamente."
          : `Scan ${statusLabel(detail.status)}.`,
      );
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Não foi possível iniciar o scan.",
      );
    } finally {
      setExecuting(false);
    }
  }

  async function handleExifUpload() {
    setError(null);
    setNotice(null);
    if (!authorized) {
      setError("Confirme a autorização antes de enviar um arquivo para o ExifTool.");
      return;
    }
    if (!exifFile) {
      setError("Escolha um arquivo para extrair metadados.");
      return;
    }
    setUploading(true);
    try {
      const detail = await uploadExif(exifFile);
      setScan(detail);
      setTarget(detail.target || exifFile.name);
      setTab("results");
      await Promise.allSettled([loadScanExtras(detail.id), refreshHistory()]);
      setNotice("Metadados extraídos. Confira os cards e o mapa, se houver GPS.");
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Não foi possível processar o arquivo.",
      );
    } finally {
      setUploading(false);
    }
  }

  async function handleDelete(id: string) {
    if (!window.confirm("Excluir este scan e todos os resultados dele?")) return;
    setError(null);
    try {
      await deleteScan(id);
      if (scan?.id === id) {
        setScan(null);
        setPoints([]);
        setGraph({ nodes: [], edges: [] });
      }
      await refreshHistory();
      setNotice("Scan excluído.");
    } catch (caught) {
      setError(
        caught instanceof ApiError ? caught.message : "Não foi possível excluir o scan.",
      );
    }
  }

  function handleExport() {
    if (!scan) return;
    const payload = {
      exported_at: new Date().toISOString(),
      scan,
      map: { points },
      graph,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `dust-panel-scan-${scan.id}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  function handleLogout() {
    clearToken();
    router.replace("/login");
  }

  if (!ready) {
    return (
      <main className="grid min-h-screen place-items-center px-6">
        <div className="flex items-center gap-3 text-sm font-bold uppercase tracking-[0.22em] text-ice-200">
          <span className="spinner" aria-hidden="true" />
          Verificando sessão
        </div>
      </main>
    );
  }

  return (
    <div className="relative min-h-screen">
      <HyogaBackdrop compact />
      <header className="relative border-b border-ice-300/12 bg-navy-950/55 backdrop-blur-xl">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="grid h-11 w-11 place-items-center rounded-2xl border border-ice-200/35 bg-ice-400/10 shadow-glow">
              <svg viewBox="0 0 64 64" className="h-7 w-7" aria-hidden="true">
                <path d="M32 4 46 25 32 60 18 25Z" fill="none" stroke="#bae6fd" strokeWidth="3" />
                <path d="M18 25h28M32 4v56M18 25l14 13 14-13" fill="none" stroke="#38bdf8" strokeWidth="2" />
              </svg>
            </div>
            <div>
              <p className="text-[11px] font-black uppercase tracking-[0.32em] text-ice-300">
                OSINT autorizado
              </p>
              <h1 className="text-2xl font-black tracking-tight text-white">DUST PANEL</h1>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="hidden rounded-full border border-emerald-300/25 bg-emerald-400/10 px-3 py-1.5 text-xs font-bold uppercase tracking-[0.14em] text-emerald-200 sm:inline-flex">
              sessão privada
            </span>
            <button type="button" onClick={handleLogout} className="ghost-button rounded-xl px-4 py-2.5 text-sm font-bold">
              Sair
            </button>
          </div>
        </div>
      </header>

      <main className="relative mx-auto grid max-w-[1600px] gap-5 px-4 py-5 sm:px-6 lg:px-8 xl:grid-cols-[350px_minmax(0,1fr)]">
        <aside className="space-y-5 xl:sticky xl:top-5 xl:max-h-[calc(100vh-2.5rem)] xl:overflow-y-auto xl:pr-1">
          <section className="ice-panel crystal-edge rounded-3xl p-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.24em] text-ice-300">
                  Módulos
                </p>
                <h2 className="mt-2 text-xl font-black text-white">Arsenal de gelo</h2>
                <p className="mt-1 text-sm leading-6 text-slate-400">
                  {compatibleSelected.length} compatíveis selecionados
                  {activeSelected.length ? ` · ${activeSelected.length} ativo(s)` : ""}
                </p>
              </div>
              {loading ? <span className="spinner mt-1" aria-label="Carregando módulos" /> : null}
            </div>

            <div className="mt-4 grid grid-cols-3 gap-2">
              <button type="button" onClick={() => selectPreset("safe")} className="ghost-button rounded-lg px-2 py-2 text-xs font-bold">
                Seguros
              </button>
              <button type="button" onClick={() => selectPreset("compatible")} className="ghost-button rounded-lg px-2 py-2 text-xs font-bold">
                Compatíveis
              </button>
              <button type="button" onClick={() => selectPreset("none")} className="ghost-button rounded-lg px-2 py-2 text-xs font-bold">
                Limpar
              </button>
            </div>

            <div className="mt-5 space-y-6">
              {groupedModules.map(([category, categoryModules]) => (
                <div key={category}>
                  <h3 className="mb-2 flex items-center gap-2 text-xs font-black uppercase tracking-[0.2em] text-slate-400">
                    <span className="h-1.5 w-1.5 rotate-45 bg-ice-300" aria-hidden="true" />
                    {category}
                  </h3>
                  <div className="space-y-2">
                    {categoryModules.map((module) => (
                      <ModuleToggle
                        key={module.id}
                        module={module}
                        checked={selected.includes(module.id)}
                        compatible={moduleSupportsTarget(module.target_types, targetType)}
                        onChange={toggleModule}
                      />
                    ))}
                  </div>
                </div>
              ))}
              {!loading && !modules.length ? (
                <div className="rounded-2xl border border-dashed border-ice-300/20 bg-navy-950/55 p-4 text-sm leading-6 text-slate-400">
                  Nenhum módulo foi retornado pela API. Verifique o backend e tente recarregar.
                  <button type="button" onClick={() => void loadInitial()} className="ghost-button mt-3 block rounded-lg px-3 py-2 text-xs font-bold">
                    Recarregar painel
                  </button>
                </div>
              ) : null}
            </div>
          </section>

          <section className="ice-panel crystal-edge rounded-3xl p-5">
            <div className="flex items-center justify-between gap-3">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.24em] text-ice-300">
                  Histórico
                </p>
                <h2 className="mt-2 text-xl font-black text-white">Scans recentes</h2>
              </div>
              <button
                type="button"
                onClick={() => void refreshHistory().catch((caught) => setError(caught instanceof ApiError ? caught.message : "Falha ao atualizar histórico."))}
                className="ghost-button rounded-lg px-3 py-2 text-xs font-bold"
              >
                Atualizar
              </button>
            </div>

            <div className="mt-4 space-y-2">
              {history.map((item) => (
                <div
                  key={item.id}
                  className={`rounded-2xl border p-3 transition ${
                    scan?.id === item.id
                      ? "border-ice-300/45 bg-ice-400/10"
                      : "border-ice-300/10 bg-navy-950/50 hover:border-ice-300/28"
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => void loadScan(item.id).catch((caught) => setError(caught instanceof ApiError ? caught.message : "Falha ao abrir scan."))}
                    className="block w-full text-left"
                  >
                    <span className="flex items-center justify-between gap-3">
                      <span className="min-w-0 truncate font-bold text-ice-50">{item.target}</span>
                      <span className="flex-none rounded-full border border-ice-300/20 px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide text-ice-200">
                        {statusLabel(item.status)}
                      </span>
                    </span>
                    <span className="mt-1 block text-xs text-slate-400">
                      {item.target_type || "alvo"} · {formatDate(item.created_at)}
                      {scoreValue(item.score) !== null ? ` · score ${scoreValue(item.score)}` : ""}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDelete(item.id)}
                    className="mt-2 text-xs font-bold text-rose-300 hover:text-rose-100"
                  >
                    Excluir
                  </button>
                </div>
              ))}
              {!loading && !history.length ? (
                <p className="rounded-2xl border border-dashed border-ice-300/15 bg-navy-950/45 p-4 text-sm leading-6 text-slate-400">
                  Nenhum scan salvo ainda.
                </p>
              ) : null}
            </div>
          </section>
        </aside>

        <section className="min-w-0 space-y-5">
          {error ? (
            <div role="alert" className="rounded-2xl border border-rose-300/30 bg-rose-500/10 px-5 py-4 text-sm leading-6 text-rose-100 shadow-frost">
              <strong className="font-black">Atenção:</strong> {error}
            </div>
          ) : null}
          {notice ? (
            <div role="status" className="rounded-2xl border border-emerald-300/25 bg-emerald-400/10 px-5 py-4 text-sm leading-6 text-emerald-100 shadow-frost">
              {notice}
            </div>
          ) : null}

          <form onSubmit={handleExecute} className="ice-panel crystal-edge rounded-3xl p-5 sm:p-6">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.24em] text-ice-300">
                  Novo scan
                </p>
                <h2 className="mt-2 text-2xl font-black tracking-tight text-white">
                  Qual rastro vamos seguir?
                </h2>
              </div>
              <span className="rounded-full border border-ice-300/25 bg-ice-400/10 px-3 py-1.5 text-xs font-black uppercase tracking-[0.16em] text-ice-100">
                tipo: {TARGET_LABELS[targetType]}
              </span>
            </div>

            <div className="mt-5 flex flex-col gap-3 lg:flex-row">
              <label className="sr-only" htmlFor="target">Alvo</label>
              <input
                id="target"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                className="field min-w-0 flex-1 px-5 py-4 font-mono text-base"
                placeholder="username, e-mail, domínio, IP, URL, carteira, telefone +55… ou empresas: padaria em Campinas"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
              />
              <button
                type="submit"
                disabled={executing || loading}
                className="primary-button flex items-center justify-center gap-3 rounded-xl px-7 py-4 font-black uppercase tracking-[0.14em] lg:min-w-44"
              >
                {executing ? <span className="spinner border-navy-900/25 border-t-navy-950" aria-hidden="true" /> : null}
                {executing ? "Criando" : "Executar"}
              </button>
            </div>

            <div className="mt-5 grid gap-3 lg:grid-cols-2">
              <label className="flex cursor-pointer items-start gap-3 rounded-2xl border border-ice-300/14 bg-navy-950/55 p-4 text-sm leading-6 text-slate-300">
                <input
                  type="checkbox"
                  checked={authorized}
                  onChange={(event) => setAuthorized(event.target.checked)}
                  className="mt-1 h-4 w-4 accent-sky-400"
                />
                <span>
                  <strong className="text-ice-50">Autorização confirmada.</strong> O alvo é meu
                  ou tenho permissão explícita para investigá-lo.
                </span>
              </label>

              {activeSelected.length ? (
                <label className="flex cursor-pointer items-start gap-3 rounded-2xl border border-amber-300/30 bg-amber-300/10 p-4 text-sm leading-6 text-amber-100">
                  <input
                    type="checkbox"
                    checked={activeAuthorized}
                    onChange={(event) => setActiveAuthorized(event.target.checked)}
                    className="mt-1 h-4 w-4 accent-amber-300"
                  />
                  <span>
                    <strong>Scan ativo autorizado.</strong> Entendo que módulos como crawler ou
                    Nuclei podem tocar diretamente a infraestrutura do alvo.
                  </span>
                </label>
              ) : (
                <div className="rounded-2xl border border-ice-300/10 bg-navy-950/40 p-4 text-sm leading-6 text-slate-400">
                  Nenhum módulo ativo compatível está selecionado. A confirmação extra aparece
                  somente quando necessário.
                </div>
              )}
            </div>

            <div className="mt-4 flex flex-wrap gap-x-6 gap-y-3 text-sm text-slate-300">
              <label className="flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={geolocate} onChange={(event) => setGeolocate(event.target.checked)} className="h-4 w-4 accent-sky-400" />
                Geolocalizar IPs no mapa
              </label>
              <label className="flex cursor-pointer items-center gap-2">
                <input type="checkbox" checked={forceRefresh} onChange={(event) => setForceRefresh(event.target.checked)} className="h-4 w-4 accent-sky-400" />
                Ignorar cache de 24h
              </label>
              <span className="text-slate-500">
                Sem chave de API: módulo pulado, fluxo continua.
              </span>
            </div>
          </form>

          <section className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_360px]">
            <div className="ice-panel crystal-edge rounded-3xl p-5 sm:p-6">
              <ScoreGauge score={scoreValue(scan?.score)} status={scan ? statusLabel(scan.status) : undefined} />
              <div className="mt-6 grid grid-cols-3 gap-3 text-center">
                <div className="rounded-2xl border border-ice-300/12 bg-navy-950/55 p-4">
                  <p className="text-2xl font-black text-white">{scan?.entities.length ?? 0}</p>
                  <p className="mt-1 text-[11px] font-bold uppercase tracking-[0.16em] text-slate-400">entidades</p>
                </div>
                <div className="rounded-2xl border border-ice-300/12 bg-navy-950/55 p-4">
                  <p className="text-2xl font-black text-white">{points.length}</p>
                  <p className="mt-1 text-[11px] font-bold uppercase tracking-[0.16em] text-slate-400">pins</p>
                </div>
                <div className="rounded-2xl border border-ice-300/12 bg-navy-950/55 p-4">
                  <p className="text-2xl font-black text-white">{graph.nodes.length}</p>
                  <p className="mt-1 text-[11px] font-bold uppercase tracking-[0.16em] text-slate-400">nós</p>
                </div>
              </div>
              {scan ? (
                <div className="mt-5 flex flex-wrap gap-2">
                  <button type="button" onClick={handleExport} className="ghost-button rounded-xl px-4 py-2.5 text-sm font-bold">
                    Exportar JSON
                  </button>
                  <button type="button" onClick={() => void handleDelete(scan.id)} className="rounded-xl border border-rose-300/30 bg-rose-400/10 px-4 py-2.5 text-sm font-bold text-rose-200 hover:bg-rose-400/15">
                    Excluir scan
                  </button>
                  <span className="self-center text-xs text-slate-500">
                    {scan.target} · {formatDate(scan.created_at)} · ID {scan.id}
                  </span>
                </div>
              ) : null}
            </div>

            <div className="ice-panel crystal-edge rounded-3xl p-5 sm:p-6">
              <p className="text-xs font-black uppercase tracking-[0.24em] text-ice-300">
                Metadados
              </p>
              <h2 className="mt-2 text-xl font-black text-white">ExifTool</h2>
              <p className="mt-2 text-sm leading-6 text-slate-400">
                Envie uma imagem ou documento seu para extrair metadados. GPS, se existir,
                pode virar pin no mapa.
              </p>
              <input
                ref={fileInputRef}
                type="file"
                className="sr-only"
                onChange={(event: ChangeEvent<HTMLInputElement>) => setExifFile(event.target.files?.[0] || null)}
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="ghost-button mt-4 w-full truncate rounded-xl px-4 py-3 text-left text-sm font-bold"
              >
                {exifFile ? exifFile.name : "Escolher arquivo"}
              </button>
              <button
                type="button"
                onClick={() => void handleExifUpload()}
                disabled={uploading || !exifFile}
                className="primary-button mt-3 flex w-full items-center justify-center gap-3 rounded-xl px-4 py-3 font-black uppercase tracking-[0.12em]"
              >
                {uploading ? <span className="spinner border-navy-900/25 border-t-navy-950" aria-hidden="true" /> : null}
                {uploading ? "Extraindo" : "Extrair metadados"}
              </button>
              <p className="mt-3 text-xs leading-5 text-slate-500">
                Usa a mesma confirmação de autorização do scan.
              </p>
            </div>
          </section>

          <section className="ice-panel crystal-edge rounded-3xl p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <p className="text-xs font-black uppercase tracking-[0.24em] text-ice-300">
                  Progresso
                </p>
                <h2 className="mt-2 text-xl font-black text-white">
                  {scan ? `${progress.finished}/${progress.total} módulos finalizados` : "Nenhum scan aberto"}
                </h2>
              </div>
              {scan && RUNNING_STATUSES.has(normalizedStatus(scan.status)) ? (
                <span className="flex items-center gap-2 rounded-full border border-ice-300/25 bg-ice-400/10 px-3 py-1.5 text-xs font-bold uppercase tracking-[0.14em] text-ice-100">
                  <span className="spinner" aria-hidden="true" /> atualizando a cada 2s
                </span>
              ) : null}
            </div>

            <div className="mt-4 h-2.5 overflow-hidden rounded-full bg-navy-950/80">
              <div
                className="h-full rounded-full bg-gradient-to-r from-ice-500 via-ice-300 to-cyan-300 shadow-glow transition-all duration-500"
                style={{ width: `${scan ? progress.percent : 0}%` }}
              />
            </div>

            <div className="mt-5 grid gap-2 md:grid-cols-2 2xl:grid-cols-3">
              {(scan?.modules || []).map((run, index) => {
                const id = moduleRunId(run);
                const info = modules.find((module) => module.id === id);
                const count = run.result_count ?? run.results_count;
                return (
                  <div key={`${id}-${index}`} className="flex items-start gap-3 rounded-2xl border border-ice-300/10 bg-navy-950/55 p-3.5">
                    <StatusIcon status={run.status} />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="font-bold text-ice-50">{run.name || info?.name || id}</p>
                        <span className="text-[11px] font-black uppercase tracking-[0.14em] text-slate-400">
                          {statusLabel(run.status)}
                        </span>
                      </div>
                      <p className="mt-1 text-xs leading-5 text-slate-400">
                        {run.reason || run.error || run.message ||
                          (typeof count === "number" ? `${count} resultado(s)` : "Aguardando retorno do módulo.")}
                      </p>
                    </div>
                  </div>
                );
              })}
              {!scan ? (
                <p className="rounded-2xl border border-dashed border-ice-300/15 bg-navy-950/45 p-4 text-sm leading-6 text-slate-400 md:col-span-2 2xl:col-span-3">
                  Execute um scan ou abra um item do histórico. Cada módulo mostrará spinner,
                  check, skipped ou erro aqui.
                </p>
              ) : null}
            </div>
          </section>

          <section className="ice-panel crystal-edge rounded-3xl p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex rounded-2xl border border-ice-300/14 bg-navy-950/65 p-1" role="tablist" aria-label="Visualizações do scan">
                {([
                  ["results", "Resultados"],
                  ["map", "Mapa"],
                  ["graph", "Graph"],
                ] as [Tab, string][]).map(([value, label]) => (
                  <button
                    key={value}
                    type="button"
                    role="tab"
                    aria-selected={tab === value}
                    onClick={() => setTab(value)}
                    className={`rounded-xl px-4 py-2.5 text-sm font-black transition ${
                      tab === value
                        ? "bg-gradient-to-r from-ice-500 to-cyan-500 text-white shadow-glow"
                        : "text-slate-400 hover:text-ice-100"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <p className="text-sm text-slate-400">
                {scan
                  ? `${filteredEntities.length} de ${scan.entities.length} entidades visíveis`
                  : "Sem scan selecionado"}
              </p>
            </div>

            <div className="mt-5">
              {tab === "results" ? (
                <>
                  <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-4">
                    <input
                      value={query}
                      onChange={(event) => setQuery(event.target.value)}
                      className="field px-4 py-3"
                      placeholder="Filtrar por texto, valor ou relação"
                      aria-label="Filtrar resultados por texto"
                    />
                    <select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)} className="field px-4 py-3" aria-label="Filtrar por tipo">
                      <option value="all">Todos os tipos</option>
                      {entityTypes.map((type) => <option key={type} value={type}>{type}</option>)}
                    </select>
                    <select value={moduleFilter} onChange={(event) => setModuleFilter(event.target.value)} className="field px-4 py-3" aria-label="Filtrar por módulo">
                      <option value="all">Todos os módulos</option>
                      {entityModules.map((module) => <option key={module} value={module}>{module}</option>)}
                    </select>
                    <select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)} className="field px-4 py-3" aria-label="Filtrar por severidade">
                      <option value="all">Todas as severidades</option>
                      {severities.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
                    </select>
                  </div>

                  <div className="mt-5 grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
                    {filteredEntities.map((entity, index) => {
                      const preview = metadataPreview(entity.metadata);
                      const company = isCompany(entity);
                      const opportunityScore = metaNumber(entity, "opportunity_score");
                      const opportunityReasons = metaStringList(entity, "opportunity_reasons");
                      const companyWebsite = metaString(entity, "website");
                      const whatsappUrl = metaString(entity, "whatsapp_url");
                      const mailtoUrl = metaString(entity, "mailto_url");
                      const proposalDraft = metaString(entity, "proposal_draft");
                      const cardKey = `${entity.id ?? entity.value}-${index}`;
                      return (
                        <article
                          key={`${entity.id ?? entity.value}-${index}`}
                          className="ice-panel-soft crystal-edge overflow-hidden rounded-2xl p-4"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="rounded-full border border-ice-300/25 bg-ice-400/10 px-2.5 py-1 text-[11px] font-black uppercase tracking-[0.14em] text-ice-100">
                              {entity.type}
                            </span>
                            {entity.severity ? (
                              <span className="rounded-full border border-rose-300/25 bg-rose-400/10 px-2.5 py-1 text-[11px] font-black uppercase tracking-[0.14em] text-rose-200">
                                {entity.severity}
                              </span>
                            ) : null}
                            {entity.confidence !== null && entity.confidence !== undefined ? (
                              <span className="text-xs text-slate-400">confiança {entity.confidence}</span>
                            ) : null}
                            {company && opportunityScore !== null ? (
                              <span className="rounded-full border border-orange-300/35 bg-orange-400/15 px-2.5 py-1 text-[11px] font-black uppercase tracking-[0.14em] text-orange-200">
                                oportunidade {opportunityScore}/100
                              </span>
                            ) : null}
                          </div>
                          <h3 className="mt-3 break-words text-base font-black leading-6 text-white">
                            {entity.label || entity.value}
                          </h3>
                          {entity.label && entity.label !== entity.value ? (
                            <p className="mt-1 break-all font-mono text-xs leading-5 text-slate-400">{entity.value}</p>
                          ) : null}
                          <dl className="mt-4 space-y-1.5 text-sm">
                            <div className="flex justify-between gap-4">
                              <dt className="text-slate-500">Fonte</dt>
                              <dd className="text-right font-semibold text-ice-100">{entityModule(entity)}</dd>
                            </div>
                            {entity.relation ? (
                              <div className="flex justify-between gap-4">
                                <dt className="text-slate-500">Relação</dt>
                                <dd className="text-right text-slate-300">{entity.relation}</dd>
                              </div>
                            ) : null}
                            {entity.ip || entity.asn || entity.country ? (
                              <div className="flex justify-between gap-4">
                                <dt className="text-slate-500">Infra</dt>
                                <dd className="text-right text-slate-300">
                                  {[entity.ip, entity.asn, entity.city, entity.country].filter(Boolean).join(" · ")}
                                </dd>
                              </div>
                            ) : null}
                          </dl>
                          {company ? (
                            <div className="mt-4 space-y-3">
                              {metaString(entity, "address") ? (
                                <p className="text-sm leading-6 text-slate-300">
                                  {metaString(entity, "address")}
                                </p>
                              ) : null}
                              {metaString(entity, "phone") || metaString(entity, "email") ? (
                                <p className="break-words text-sm leading-6 text-slate-400">
                                  {[metaString(entity, "phone"), metaString(entity, "email")]
                                    .filter(Boolean)
                                    .join(" · ")}
                                </p>
                              ) : null}
                              {opportunityReasons.length ? (
                                <ul className="list-inside list-disc space-y-1 text-sm leading-6 text-orange-100/90">
                                  {opportunityReasons.map((reason) => (
                                    <li key={reason}>{reason}</li>
                                  ))}
                                </ul>
                              ) : null}
                              <div className="flex flex-wrap gap-2">
                                {companyWebsite ? (
                                  <a
                                    href={companyWebsite}
                                    target="_blank"
                                    rel="noreferrer noopener"
                                    className="ghost-button rounded-xl px-3.5 py-2 text-sm font-bold"
                                  >
                                    Abrir site ↗
                                  </a>
                                ) : (
                                  <span className="rounded-xl border border-amber-300/25 bg-amber-300/10 px-3.5 py-2 text-sm font-bold text-amber-200">
                                    Sem site
                                  </span>
                                )}
                                {whatsappUrl ? (
                                  <a
                                    href={whatsappUrl}
                                    target="_blank"
                                    rel="noreferrer noopener"
                                    className="rounded-xl border border-emerald-300/30 bg-emerald-400/10 px-3.5 py-2 text-sm font-bold text-emerald-200 hover:bg-emerald-400/15"
                                  >
                                    WhatsApp
                                  </a>
                                ) : null}
                                {mailtoUrl ? (
                                  <a
                                    href={mailtoUrl}
                                    className="ghost-button rounded-xl px-3.5 py-2 text-sm font-bold"
                                  >
                                    E-mail
                                  </a>
                                ) : null}
                                {proposalDraft ? (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      void navigator.clipboard
                                        ?.writeText(proposalDraft)
                                        .then(() => setCopiedProposal(cardKey))
                                        .catch(() => setCopiedProposal(null));
                                    }}
                                    className="ghost-button rounded-xl px-3.5 py-2 text-sm font-bold"
                                  >
                                    {copiedProposal === cardKey
                                      ? "Proposta copiada ✓"
                                      : "Copiar proposta"}
                                  </button>
                                ) : null}
                              </div>
                              <p className="text-xs leading-5 text-slate-500">
                                Rascunho pronto pra revisar — nada é enviado automaticamente.
                              </p>
                            </div>
                          ) : null}
                          {!company && entity.url ? (
                            <a
                              href={entity.url}
                              target="_blank"
                              rel="noreferrer noopener"
                              className="mt-4 inline-flex break-all text-sm font-bold text-ice-300 underline decoration-ice-300/35 underline-offset-4 hover:text-white"
                            >
                              Abrir fonte ↗
                            </a>
                          ) : null}
                          {preview ? (
                            <details className="mt-4 rounded-xl border border-ice-300/10 bg-navy-950/65 p-3">
                              <summary className="cursor-pointer text-xs font-black uppercase tracking-[0.16em] text-ice-200">
                                Metadados
                              </summary>
                              <pre className="mt-3 max-h-64 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-5 text-slate-300">
                                {preview}
                              </pre>
                            </details>
                          ) : null}
                        </article>
                      );
                    })}
                  </div>

                  {!filteredEntities.length ? (
                    <div className="mt-5 grid min-h-64 place-items-center rounded-2xl border border-dashed border-ice-300/18 bg-navy-950/45 px-6 text-center">
                      <div>
                        <div className="mx-auto mb-4 h-12 w-12 rotate-45 border border-ice-300/30 bg-ice-400/10 shadow-glow" />
                        <h3 className="text-lg font-black text-ice-50">
                          {scan ? "Nenhuma entidade neste filtro" : "A constelação ainda está vazia"}
                        </h3>
                        <p className="mx-auto mt-2 max-w-md text-sm leading-6 text-slate-400">
                          {scan
                            ? "Ajuste os filtros ou aguarde os módulos terminarem."
                            : "Informe o alvo, confirme a autorização e execute os módulos compatíveis."}
                        </p>
                      </div>
                    </div>
                  ) : null}
                </>
              ) : null}

              {tab === "map" ? <MapView points={points} /> : null}
              {tab === "graph" ? <GraphView data={graph} /> : null}
            </div>
          </section>
        </section>
      </main>

      <footer className="relative mx-auto max-w-[1600px] px-4 pb-8 text-center text-xs leading-6 text-slate-500 sm:px-6 lg:px-8">
        Dust Panel · uso privado e autorizado · consultas externas só acontecem nos módulos selecionados.
      </footer>
    </div>
  );
}
