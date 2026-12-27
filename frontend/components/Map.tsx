"use client";

import { useEffect, useRef } from "react";
import type { Map as LeafletMap, LayerGroup } from "leaflet";
import "leaflet/dist/leaflet.css";
import type { MapPoint } from "@/lib/types";

const TYPE_COLORS: Record<string, string> = {
  ip: "#38bdf8",
  domain: "#22d3ee",
  subdomain: "#67e8f9",
  email: "#fbbf24",
  username: "#a78bfa",
  profile: "#a78bfa",
  url: "#34d399",
  wallet: "#f472b6",
  vulnerability: "#fb7185",
  breach: "#fb7185",
  file: "#e2e8f0",
  location: "#facc15",
  company: "#fb923c",
  company_site: "#fb923c",
};

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function pinSymbol(type?: string): string {
  const normalized = (type || "ip").toLowerCase();
  if (normalized.includes("mail")) return "@";
  if (normalized.includes("user") || normalized.includes("profile")) return "U";
  if (normalized.includes("domain")) return "D";
  if (normalized.includes("wallet")) return "◈";
  if (normalized.includes("vuln") || normalized.includes("breach")) return "!";
  if (normalized.includes("company")) return "E";
  return "IP";
}

export default function Map({ points }: { points: MapPoint[] }) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mapRef = useRef<LeafletMap | null>(null);
  const layerRef = useRef<LayerGroup | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function render() {
      if (!containerRef.current) return;
      const L = await import("leaflet");
      if (cancelled || !containerRef.current) return;

      if (!mapRef.current) {
        mapRef.current = L.map(containerRef.current, {
          worldCopyJump: true,
          zoomControl: true,
        }).setView([18, 0], 2);

        L.tileLayer(
          "https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png",
          {
            attribution:
              '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> &copy; <a href="https://carto.com/attributions">CARTO</a>',
            maxZoom: 19,
            subdomains: "abcd",
          },
        ).addTo(mapRef.current);
        layerRef.current = L.layerGroup().addTo(mapRef.current);
      }

      const layer = layerRef.current;
      if (!layer || !mapRef.current) return;
      layer.clearLayers();

      const bounds: [number, number][] = [];
      for (const point of points) {
        const type = (point.type || "ip").toLowerCase();
        const color = TYPE_COLORS[type] || "#7dd3fc";
        const icon = L.divIcon({
          className: "",
          html: `<div class="dust-map-pin" style="background:${color};color:${color}"><span style="color:#fff">${escapeHtml(pinSymbol(type))}</span></div>`,
          iconSize: [28, 28],
          iconAnchor: [14, 26],
          popupAnchor: [0, -24],
        });
        const title = point.label || point.value || point.ip || "Resultado geolocalizado";
        const isCompany = type.includes("company");
        const rows = [
          ["IP", point.ip],
          ["Valor", !isCompany && point.value && point.value !== point.ip ? point.value : undefined],
          ["Endereço", point.address],
          ["Telefone", point.phone],
          ["Categoria", point.category],
          [
            "Oportunidade",
            point.opportunity_score !== null && point.opportunity_score !== undefined
              ? `${point.opportunity_score}/100`
              : undefined,
          ],
          ["ASN", point.asn],
          ["Local", [point.city, point.country].filter(Boolean).join(", ") || undefined],
          ["Ferramenta", point.tool || point.module],
          ["Tipo", point.type],
          ["Coordenadas", `${point.lat.toFixed(5)}, ${point.lng.toFixed(5)}`],
        ]
          .filter(([, value]) => value)
          .map(
            ([label, value]) =>
              `<div style="display:flex;justify-content:space-between;gap:18px"><span style="color:#7dd3fc">${escapeHtml(label)}</span><strong style="text-align:right;word-break:break-word">${escapeHtml(value)}</strong></div>`,
          )
          .join("");
        const siteLink =
          point.website && /^https?:\/\//i.test(point.website)
            ? `<div style="margin-top:8px"><a href="${escapeHtml(point.website)}" target="_blank" rel="noreferrer noopener" style="color:#38bdf8;font-weight:800">Abrir site ↗</a></div>`
            : isCompany
              ? `<div style="margin-top:8px;color:#fbbf24;font-weight:700">Sem site cadastrado</div>`
              : "";

        L.marker([point.lat, point.lng], { icon })
          .bindPopup(
            `<div style="min-width:220px"><div style="font-size:15px;font-weight:800;margin-bottom:8px;word-break:break-word">${escapeHtml(title)}</div>${rows}${siteLink}</div>`,
          )
          .addTo(layer);
        bounds.push([point.lat, point.lng]);
      }

      if (bounds.length === 1) {
        mapRef.current.setView(bounds[0], 6);
      } else if (bounds.length > 1) {
        mapRef.current.fitBounds(bounds, { padding: [42, 42], maxZoom: 8 });
      } else {
        mapRef.current.setView([18, 0], 2);
      }

      window.setTimeout(() => mapRef.current?.invalidateSize(), 80);
    }

    void render();
    return () => {
      cancelled = true;
    };
  }, [points]);

  useEffect(
    () => () => {
      mapRef.current?.remove();
      mapRef.current = null;
      layerRef.current = null;
    },
    [],
  );

  return (
    <div className="relative overflow-hidden rounded-2xl border border-ice-300/15 bg-navy-950">
      <div ref={containerRef} className="h-[560px] min-h-[420px] w-full" />
      {!points.length ? (
        <div className="pointer-events-none absolute inset-x-4 bottom-4 rounded-xl border border-ice-300/15 bg-navy-950/88 px-4 py-3 text-sm text-slate-300 shadow-frost backdrop-blur">
          Nenhum pin neste scan ainda. Geolocalize IPs ou busque empresas com “empresas: padaria em Campinas”.
        </div>
      ) : (
        <div className="pointer-events-none absolute left-4 top-4 rounded-full border border-ice-300/20 bg-navy-950/85 px-3 py-1.5 text-xs font-bold uppercase tracking-[0.16em] text-ice-200 backdrop-blur">
          {points.length} {points.length === 1 ? "pin" : "pins"}
        </div>
      )}
    </div>
  );
}
