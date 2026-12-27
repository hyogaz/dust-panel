"use client";

import { useMemo } from "react";
import ReactFlow, {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  type Edge,
  type Node,
} from "reactflow";
import "reactflow/dist/style.css";
import type { GraphData } from "@/lib/types";

const TYPE_COLORS: Record<string, string> = {
  target: "#e0f2fe",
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
};

function truncate(value: string, max = 34): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

export default function Graph({ data }: { data: GraphData }) {
  const { nodes, edges } = useMemo(() => {
    const inputNodes = data.nodes ?? [];
    const centerIndex = Math.max(
      0,
      inputNodes.findIndex(
        (node) =>
          node.type?.toLowerCase() === "target" ||
          node.id === "target" ||
          node.id === "central" ||
          node.id === "root",
      ),
    );
    const ordered = inputNodes.length
      ? [
          inputNodes[centerIndex],
          ...inputNodes.filter((_, index) => index !== centerIndex),
        ]
      : [];
    const childCount = Math.max(1, ordered.length - 1);

    const flowNodes: Node[] = ordered.map((node, index) => {
      const type = (node.type || (index === 0 ? "target" : "result")).toLowerCase();
      const color = TYPE_COLORS[type] || "#7dd3fc";
      const label = node.label || node.value || node.id;
      const ring = index === 0 ? 0 : Math.floor((index - 1) / 18);
      const positionInRing = index === 0 ? 0 : (index - 1) % 18;
      const countInRing = Math.min(18, childCount - ring * 18);
      const angle =
        index === 0
          ? 0
          : (positionInRing / Math.max(1, countInRing)) * Math.PI * 2 - Math.PI / 2;
      const radius = 270 + ring * 230;
      const position =
        node.position ??
        (typeof node.x === "number" && typeof node.y === "number"
          ? { x: node.x, y: node.y }
          : index === 0
            ? { x: 0, y: 0 }
            : { x: Math.cos(angle) * radius, y: Math.sin(angle) * radius });

      return {
        id: String(node.id),
        position,
        data: {
          label: (
            <div className="max-w-[190px] text-left">
              <div
                className="text-[10px] font-black uppercase tracking-[0.18em]"
                style={{ color }}
              >
                {type}
              </div>
              <div className="mt-1 break-words text-sm font-bold leading-5 text-white" title={label}>
                {truncate(label)}
              </div>
              {node.module || node.source ? (
                <div className="mt-1 text-[11px] text-slate-400">
                  {node.module || node.source}
                </div>
              ) : null}
            </div>
          ),
        },
        style: {
          width: index === 0 ? 220 : 196,
          border: `1px solid ${color}`,
          borderRadius: index === 0 ? 22 : 16,
          background:
            index === 0
              ? "linear-gradient(145deg, rgba(14,116,144,.92), rgba(7,24,47,.96))"
              : "linear-gradient(150deg, rgba(13,43,82,.94), rgba(3,11,26,.96))",
          boxShadow: `0 18px 44px rgba(0,0,0,.42), 0 0 24px ${color}33, inset 0 1px 0 rgba(255,255,255,.1)`,
          color: "#e0f2fe",
          padding: 12,
        },
      };
    });

    const knownIds = new Set(flowNodes.map((node) => node.id));
    const flowEdges: Edge[] = (data.edges ?? [])
      .filter((edge) => knownIds.has(String(edge.source)) && knownIds.has(String(edge.target)))
      .map((edge, index) => ({
        id: String(edge.id || `${edge.source}-${edge.target}-${index}`),
        source: String(edge.source),
        target: String(edge.target),
        label: edge.label || edge.relation,
        type: "smoothstep",
        animated: true,
        markerEnd: { type: MarkerType.ArrowClosed, color: "#38bdf8" },
        style: { stroke: "rgba(56,189,248,.62)", strokeWidth: 1.5 },
        labelStyle: { fill: "#bae6fd", fontSize: 11, fontWeight: 600 },
        labelBgStyle: { fill: "#07182f", fillOpacity: 0.9 },
        labelBgPadding: [5, 3],
        labelBgBorderRadius: 6,
      }));

    return { nodes: flowNodes, edges: flowEdges };
  }, [data]);

  if (!nodes.length) {
    return (
      <div className="grid min-h-[560px] place-items-center rounded-2xl border border-dashed border-ice-300/20 bg-navy-950/55 px-6 text-center">
        <div>
          <div className="mx-auto mb-4 h-14 w-14 rotate-45 border border-ice-300/35 bg-ice-400/10 shadow-glow" />
          <h3 className="text-lg font-bold text-ice-50">Constelação vazia</h3>
          <p className="mt-2 max-w-md text-sm leading-6 text-slate-400">
            Quando o scan encontrar entidades, o alvo fica no centro e os resultados orbitam ao redor dele.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="h-[620px] overflow-hidden rounded-2xl border border-ice-300/15 bg-navy-950/80">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        fitView
        fitViewOptions={{ padding: 0.18 }}
        minZoom={0.18}
        maxZoom={1.8}
        nodesDraggable
        nodesConnectable={false}
        elementsSelectable
        proOptions={{ hideAttribution: false }}
      >
        <Background variant={BackgroundVariant.Dots} gap={26} size={1.2} color="rgba(125,211,252,.2)" />
        <Controls showInteractive={false} />
        <MiniMap
          pannable
          zoomable
          nodeColor={(node) => {
            const border = node.style?.border;
            return typeof border === "string" ? border.replace("1px solid ", "") : "#38bdf8";
          }}
          maskColor="rgba(2,8,23,.72)"
        />
      </ReactFlow>
    </div>
  );
}
