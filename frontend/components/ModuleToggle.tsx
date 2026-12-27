"use client";

import type { ModuleInfo } from "@/lib/types";

interface ModuleToggleProps {
  module: ModuleInfo;
  checked: boolean;
  compatible: boolean;
  onChange: (id: string, checked: boolean) => void;
}

export default function ModuleToggle({
  module,
  checked,
  compatible,
  onChange,
}: ModuleToggleProps) {
  const missingKey = Boolean(module.requires_key && module.configured === false);
  const unavailable = module.available === false;
  const disabled = !compatible;

  return (
    <label
      className={`group flex cursor-pointer gap-3 rounded-xl border px-3 py-2.5 transition ${
        checked && compatible
          ? "border-ice-300/45 bg-ice-400/[0.11] shadow-[inset_0_1px_0_rgba(224,242,254,.08)]"
          : "border-ice-300/10 bg-navy-950/45 hover:border-ice-300/28 hover:bg-navy-850/70"
      } ${disabled ? "cursor-not-allowed opacity-45" : ""}`}
      title={module.description || module.name}
    >
      <input
        type="checkbox"
        className="peer sr-only"
        checked={checked && compatible}
        disabled={disabled}
        onChange={(event) => onChange(module.id, event.target.checked)}
        aria-label={`Ativar módulo ${module.name}`}
      />
      <span
        aria-hidden="true"
        className={`mt-0.5 grid h-5 w-9 flex-none place-items-center rounded-full border transition ${
          checked && compatible
            ? "border-ice-200/70 bg-gradient-to-r from-ice-500 to-cyan-400 shadow-glow"
            : "border-slate-500/45 bg-slate-950/70"
        }`}
      >
        <span
          className={`block h-3.5 w-3.5 rounded-full bg-white shadow transition-transform ${
            checked && compatible ? "translate-x-2" : "-translate-x-2 opacity-70"
          }`}
        />
      </span>

      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-center gap-1.5">
          <span className="truncate text-sm font-semibold text-ice-50">
            {module.name}
          </span>
          {module.active ? (
            <span className="rounded-full border border-amber-300/35 bg-amber-300/10 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-amber-200">
              ativo
            </span>
          ) : null}
          {missingKey ? (
            <span className="rounded-full border border-rose-300/30 bg-rose-400/10 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-rose-200">
              sem chave
            </span>
          ) : null}
          {unavailable && !missingKey ? (
            <span className="rounded-full border border-slate-400/30 bg-slate-400/10 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-slate-300">
              indisponível
            </span>
          ) : null}
          {!compatible ? (
            <span className="rounded-full border border-slate-400/25 bg-slate-400/10 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide text-slate-300">
              incompatível
            </span>
          ) : null}
        </span>
        {module.description ? (
          <span className="mt-0.5 block line-clamp-2 text-xs leading-5 text-slate-400">
            {module.description}
          </span>
        ) : null}
        {module.reason ? (
          <span className="mt-1 block text-[11px] leading-4 text-rose-200/80">
            {module.reason}
          </span>
        ) : null}
      </span>
    </label>
  );
}
