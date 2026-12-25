import { useMemo, useState, type WheelEvent, type MouseEvent } from "react";
import type { GraphResponse } from "../api/client";

const NODE_COLORS: Record<string, string> = {
  domain: "#0ea5e9",
  subdomain: "#38bdf8",
  asset: "#38bdf8",
  ipv4: "#64748b",
  ipv6: "#475569",
  ip: "#64748b",
  cname: "#818cf8",
  external_service: "#f59e0b",
  mx: "#2dd4bf",
  ns: "#94a3b8",
};

export function InteractiveGraph({ data }: { data: GraphResponse }) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState<{ x: number; y: number } | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [edgeFilter, setEdgeFilter] = useState<string>("all");
  const [nodeTypeFilter, setNodeTypeFilter] = useState<string>("all");
  const [search, setSearch] = useState("");

  const edgeTypes = useMemo(() => Array.from(new Set(data.edges.map((e) => e.type))).sort(), [data.edges]);
  const nodeTypes = useMemo(() => Array.from(new Set(data.nodes.map((n) => n.type))).sort(), [data.nodes]);

  const filteredNodes = useMemo(() => {
    const q = search.trim().toLowerCase();
    return data.nodes
      .filter((n) => (nodeTypeFilter === "all" ? true : n.type === nodeTypeFilter))
      .filter((n) => (!q ? true : n.label.toLowerCase().includes(q)));
  }, [data.nodes, nodeTypeFilter, search]);

  const visibleNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes]);

  const filteredEdges = useMemo(
    () =>
      data.edges
        .filter((e) => (edgeFilter === "all" ? true : e.type === edgeFilter))
        .filter((e) => visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target)),
    [data.edges, edgeFilter, visibleNodeIds],
  );

  const positions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    const count = Math.max(filteredNodes.length, 1);
    const radius = Math.min(280, Math.max(120, count * 20));
    filteredNodes.forEach((node, idx) => {
      if (node.type === "domain" && filteredNodes.length > 1) {
        map.set(node.id, { x: 400, y: 260 });
      } else {
        const angle = (idx / count) * Math.PI * 2;
        map.set(node.id, {
          x: 400 + Math.cos(angle) * radius,
          y: 260 + Math.sin(angle) * radius,
        });
      }
    });
    return map;
  }, [filteredNodes]);

  const selectedNode = data.nodes.find((n) => n.id === selectedId) ?? null;
  const selectedEdges = useMemo(
    () => (selectedId ? data.edges.filter((e) => e.source === selectedId || e.target === selectedId) : []),
    [data.edges, selectedId],
  );

  const onExportJson = () => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "outsight-graph.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  const onWheel = (e: WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    setZoom((z) => Math.min(2.5, Math.max(0.4, z - e.deltaY * 0.001)));
  };

  const onMouseDown = (e: MouseEvent<SVGSVGElement>) => {
    setDragging({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };

  const onMouseMove = (e: MouseEvent<SVGSVGElement>) => {
    if (!dragging) return;
    setPan({ x: e.clientX - dragging.x, y: e.clientY - dragging.y });
  };

  const onMouseUp = () => setDragging(null);

  if (data.nodes.length === 0) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-10 text-center text-sm text-slate-400">
        No stored infrastructure relationships yet. Run discovery for a domain to populate the graph.
      </div>
    );
  }

  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_310px]">
      <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#080c12]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-3 py-2 text-xs text-slate-400">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search node..."
              className="w-36 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200 placeholder:text-slate-500"
            />
            <select
              value={nodeTypeFilter}
              onChange={(e) => setNodeTypeFilter(e.target.value)}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200"
            >
              <option value="all">All types ({data.nodes.length})</option>
              {nodeTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
            <select
              value={edgeFilter}
              onChange={(e) => setEdgeFilter(e.target.value)}
              className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200"
            >
              <option value="all">All edges ({data.edges.length})</option>
              {edgeTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-1.5">
            <button type="button" onClick={onExportJson} className="rounded border border-sky-800 px-2 py-0.5 text-sky-300 hover:bg-sky-900/40">
              Export JSON
            </button>
            <button type="button" onClick={() => setZoom((z) => Math.min(2.5, z + 0.2))} className="rounded border border-slate-700 px-2 py-0.5 hover:bg-slate-800">
              +
            </button>
            <button type="button" onClick={() => setZoom((z) => Math.max(0.4, z - 0.2))} className="rounded border border-slate-700 px-2 py-0.5 hover:bg-slate-800">
              -
            </button>
            <button
              type="button"
              onClick={() => {
                setZoom(1);
                setPan({ x: 0, y: 0 });
              }}
              className="rounded border border-slate-700 px-2 py-0.5 hover:bg-slate-800"
            >
              Reset
            </button>
          </div>
        </div>

        {data.truncated && (
          <div className="border-b border-amber-900/60 bg-amber-950/30 px-3 py-1.5 text-[11px] text-amber-200">
            Graph capped at {data.limit} nodes to keep rendering responsive. Apply filters to narrow results.
          </div>
        )}

        <svg
          viewBox="0 0 800 520"
          className="h-[460px] w-full cursor-grab active:cursor-grabbing"
          onWheel={onWheel}
          onMouseDown={onMouseDown}
          onMouseMove={onMouseMove}
          onMouseUp={onMouseUp}
          onMouseLeave={onMouseUp}
        >
          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {filteredEdges.map((edge) => {
              const s = positions.get(edge.source);
              const t = positions.get(edge.target);
              if (!s || !t) return null;
              const isAdded = edge.drift_state === "added";
              return (
                <line
                  key={edge.id}
                  x1={s.x}
                  y1={s.y}
                  x2={t.x}
                  y2={t.y}
                  stroke={isAdded ? "#22d3ee" : "#334155"}
                  strokeWidth={isAdded ? 2 : 1.2}
                />
              );
            })}
            {filteredNodes.map((node) => {
              const pos = positions.get(node.id);
              if (!pos) return null;
              const isSelected = node.id === selectedId;
              const isNew = node.metadata.drift_state === "new";
              return (
                <g
                  key={node.id}
                  transform={`translate(${pos.x}, ${pos.y})`}
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedId(node.id);
                  }}
                  className="cursor-pointer"
                >
                  <circle
                    r={node.type === "domain" ? 18 : 11}
                    fill={NODE_COLORS[node.type] ?? "#475569"}
                    stroke={isSelected ? "#f8fafc" : isNew ? "#22d3ee" : "#0f172a"}
                    strokeWidth={isSelected || isNew ? 2.5 : 1.5}
                  />
                  <text y={node.type === "domain" ? 31 : 23} textAnchor="middle" fill="#cbd5e1" fontSize="10">
                    {node.label.length > 24 ? `${node.label.slice(0, 21)}...` : node.label}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      </div>

      <aside className="rounded-lg border border-slate-800 bg-slate-900/60 p-4 text-xs">
        <h3 className="font-semibold text-slate-100">Node &amp; Relationship Evidence</h3>
        {selectedNode ? (
          <div className="mt-3 space-y-2 text-slate-300">
            <p>
              <span className="text-slate-500">Label:</span> <span className="font-mono">{selectedNode.label}</span>
            </p>
            <p>
              <span className="text-slate-500">Type:</span> {selectedNode.type}
            </p>
            <pre className="overflow-auto rounded bg-slate-950 p-2 text-[10px] text-slate-300">
              {JSON.stringify(selectedNode.metadata, null, 2)}
            </pre>
            {selectedEdges.length > 0 && (
              <div className="space-y-1.5 pt-2">
                <p className="text-[10px] font-semibold uppercase text-slate-500">
                  Relationships ({selectedEdges.length})
                </p>
                {selectedEdges.slice(0, 12).map((e) => (
                  <div key={e.id} className="rounded border border-slate-800 bg-slate-950/60 p-1.5 text-[10px]">
                    <p className="font-mono text-sky-400">{e.type} ({e.drift_state ?? "unchanged"})</p>
                    {e.evidence && Object.keys(e.evidence).length > 0 && (
                      <p className="text-slate-500">{JSON.stringify(e.evidence)}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : (
          <p className="mt-3 text-slate-500">Select a node to inspect metadata and supporting DNS evidence.</p>
        )}
      </aside>
    </div>
  );
}
