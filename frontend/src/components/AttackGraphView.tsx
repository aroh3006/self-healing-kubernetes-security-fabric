import cytoscape, { Core } from "cytoscape";
import { useEffect, useRef } from "react";

export interface GraphData {
  nodes: { data: Record<string, any> }[];
  edges: { data: Record<string, any> }[];
}

const TYPE_COLOR: Record<string, string> = {
  cluster: "#64748b", node: "#94a3b8", namespace: "#475569", pod: "#22d3ee", container: "#0e7490", service: "#a78bfa",
  serviceaccount: "#f0abfc", role: "#c084fc", secret: "#facc15", deployment: "#34d399", api: "#fb7185", external: "#f43f5e",
};
const TYPE_SHAPE: Record<string, string> = {
  cluster: "hexagon", node: "round-rectangle", namespace: "round-tag", pod: "ellipse", container: "ellipse", service: "diamond",
  serviceaccount: "triangle", role: "pentagon", secret: "star", deployment: "round-rectangle", api: "octagon", external: "vee",
};

export const NODE_TYPES = Object.keys(TYPE_COLOR);

interface Props {
  data: GraphData;
  hiddenTypes: Set<string>;
  onSelect: (item: { kind: "node" | "edge"; data: any } | null) => void;
  highlightPath?: string[] | null;
}

export default function AttackGraphView({ data, hiddenTypes, onSelect, highlightPath }: Props) {
  const ref = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);

  useEffect(() => {
    if (!ref.current) return;
    const c = cytoscape({
      container: ref.current,
      elements: [...data.nodes, ...data.edges] as any,
      wheelSensitivity: 0.3,
      minZoom: 0.15,
      maxZoom: 3,
      style: [
        { selector: "node", style: { label: "data(label)", "font-size": 9, color: "#cbd5e1", "text-valign": "bottom", "text-margin-y": 3, width: 18, height: 18,
            "background-color": (e: any) => TYPE_COLOR[e.data("type")] ?? "#94a3b8", shape: ((e: any) => TYPE_SHAPE[e.data("type")] ?? "ellipse") as any,
            "border-width": 1, "border-color": "#0b1020" } as any },
        { selector: "node[criticality >= 0.85]", style: { width: 26, height: 26, "border-width": 2, "border-color": "#fbbf24" } as any },
        { selector: "node[?quarantined]", style: { "border-style": "dashed", "border-color": "#f97316", opacity: 0.55 } as any },
        { selector: "node[?privileged]", style: { "border-color": "#ef4444", "border-width": 3 } as any },
        { selector: "node[?affected]", style: { "overlay-color": "#ef4444", "overlay-opacity": 0.25, "overlay-padding": 6 } as any },
        { selector: "node[?highlight]", style: { "border-color": "#ef4444", "border-width": 3 } as any },
        { selector: "edge", style: { width: 1, "line-color": "#334155", "target-arrow-color": "#334155", "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.7, opacity: 0.55 } as any },
        { selector: "edge[?attack]", style: { "line-color": "#7c3aed", "target-arrow-color": "#7c3aed", opacity: 0.7 } as any },
        { selector: "edge[?highlight]", style: { "line-color": "#ef4444", "target-arrow-color": "#ef4444", width: 3, opacity: 1 } as any },
        { selector: ".dim", style: { opacity: 0.08 } as any },
        { selector: ":selected", style: { "border-color": "#22d3ee", "border-width": 3, "line-color": "#22d3ee", "target-arrow-color": "#22d3ee" } as any },
      ],
      layout: { name: "cose", animate: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 70, numIter: 600 } as any,
    });
    c.on("tap", "node", (e) => onSelect({ kind: "node", data: e.target.data() }));
    c.on("tap", "edge", (e) => onSelect({ kind: "edge", data: e.target.data() }));
    c.on("tap", (e) => {
      if (e.target === c) onSelect(null);
    });
    cy.current = c;
    return () => {
      c.destroy();
      cy.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data]);

  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.batch(() => {
      c.nodes().forEach((n) => {
        n.style("display", hiddenTypes.has(n.data("type")) ? "none" : "element");
      });
    });
  }, [hiddenTypes, data]);

  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.elements().removeClass("dim");
    if (highlightPath && highlightPath.length) {
      const ids = new Set(highlightPath);
      c.nodes().forEach((n) => {
        if (!ids.has(n.id())) n.addClass("dim");
      });
      c.edges().forEach((e) => {
        if (!(ids.has(e.source().id()) && ids.has(e.target().id()))) e.addClass("dim");
      });
    }
  }, [highlightPath, data]);

  return <div ref={ref} data-testid="graph-canvas" className="h-[560px] w-full rounded-lg border border-ink-700 bg-ink-950" />;
}
