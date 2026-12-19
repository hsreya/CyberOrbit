import React, { useMemo } from 'react';
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  MarkerType,
  type Node,
  type Edge,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { AttackGraphNodeData, AttackIncident, AttackRelationshipEdge, GraphNodeType } from '../types';

interface AttackChainGraphProps {
  incident: AttackIncident;
  selectedEdgeId: string | null;
  selectedNodeId: string | null;
  onSelectEdge: (edge: AttackRelationshipEdge | null) => void;
  onSelectNode: (node: AttackGraphNodeData | null) => void;
}

const COLUMN_X: Record<GraphNodeType, number> = {
  ip: 40,
  event: 300,
  alert: 300,
  asset: 600,
  incident: 880,
};

function getNodeColors(nodeType: GraphNodeType, severity?: string) {
  switch (nodeType) {
    case 'ip':
      return { bg: '#fff8eb', border: '#d49b28', text: '#253835', badge: '#d49b28' };
    case 'event':
    case 'alert':
      return severity === 'CRITICAL'
        ? { bg: '#fde8e8', border: '#d94b4b', text: '#253835', badge: '#d94b4b' }
        : { bg: '#ffffff', border: '#334d4a', text: '#253835', badge: '#334d4a' };
    case 'asset':
      return { bg: '#edf5f2', border: '#2d9d78', text: '#253835', badge: '#2d9d78' };
    case 'incident':
      return { bg: '#334d4a', border: '#d49b28', text: '#ffffff', badge: '#d49b28' };
  }
}

export const AttackChainGraph: React.FC<AttackChainGraphProps> = ({
  incident,
  selectedEdgeId,
  selectedNodeId,
  onSelectEdge,
  onSelectNode,
}) => {
  const { rfNodes, rfEdges } = useMemo(() => {
    const groupedByCol = new Map<number, AttackGraphNodeData[]>();

    for (const n of incident.nodes) {
      const colX = COLUMN_X[n.nodeType] ?? 300;
      const list = groupedByCol.get(colX) || [];
      list.push(n);
      groupedByCol.set(colX, list);
    }

    const builtNodes: Node[] = [];
    for (const [colX, list] of groupedByCol.entries()) {
      list.forEach((n, idx) => {
        const colors = getNodeColors(n.nodeType, n.severity);
        const isSelected = selectedNodeId === n.id;

        builtNodes.push({
          id: n.id,
          position: { x: colX, y: 40 + idx * 125 },
          data: {
            label: (
              <div className="text-left">
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span
                    className="text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded text-white"
                    style={{ backgroundColor: colors.badge }}
                  >
                    {n.nodeType}
                  </span>
                  {n.mitreTechniqueId && (
                    <span className="text-[9px] font-mono-code font-bold text-[#b8821a]">
                      {n.mitreTechniqueId}
                    </span>
                  )}
                </div>
                <div
                  className="text-xs font-bold leading-snug break-words"
                  style={{ color: colors.text }}
                >
                  {n.label}
                </div>
                {n.subtitle && (
                  <div
                    className="text-[10px] mt-1 font-mono-code opacity-75 break-words"
                    style={{ color: colors.text }}
                  >
                    {n.subtitle}
                  </div>
                )}
              </div>
            ),
          },
          style: {
            background: colors.bg,
            border: `${isSelected ? 3 : 1.5}px solid ${isSelected ? '#d49b28' : colors.border}`,
            borderRadius: '16px',
            padding: '10px 12px',
            width: 220,
            boxShadow: isSelected
              ? '0 0 0 4px rgba(212,155,40,0.22)'
              : '0 4px 12px rgba(37,56,53,0.08)',
          },
        });
      });
    }

    const builtEdges: Edge[] = incident.edges.map((e) => {
      const isInferred = e.stageKind === 'inferred';
      const isSelected = selectedEdgeId === e.id;
      const stroke = isSelected
        ? '#d49b28'
        : isInferred
        ? '#d94b4b'
        : e.relationshipType === 'PROGRESSED_TO'
        ? '#b8821a'
        : '#334d4a';

      return {
        id: e.id,
        source: e.sourceNodeId,
        target: e.targetNodeId,
        label: `${e.relationshipType}${isInferred ? ' (inferred)' : ''}`,
        animated: e.relationshipType === 'PROGRESSED_TO',
        style: {
          stroke,
          strokeWidth: isSelected ? 3 : 1.75,
          strokeDasharray: isInferred ? '6 4' : undefined,
        },
        labelStyle: {
          fontSize: 9,
          fontWeight: 700,
          fill: isInferred ? '#d94b4b' : '#253835',
        },
        labelBgStyle: {
          fill: '#ffffff',
          fillOpacity: 0.9,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: stroke,
        },
      };
    });

    return { rfNodes: builtNodes, rfEdges: builtEdges };
  }, [incident, selectedEdgeId, selectedNodeId]);

  return (
    <div className="h-[460px] w-full rounded-2xl border border-[#d4deda] bg-[#f7faf9] overflow-hidden">
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        onEdgeClick={(_event, edge) => {
          const found = incident.edges.find((e) => e.id === edge.id) || null;
          onSelectEdge(found);
          onSelectNode(null);
        }}
        onNodeClick={(_event, node) => {
          const found = incident.nodes.find((n) => n.id === node.id) || null;
          onSelectNode(found);
          onSelectEdge(null);
        }}
        onPaneClick={() => {
          onSelectEdge(null);
          onSelectNode(null);
        }}
      >
        <Background color="#d4deda" gap={18} />
        <Controls />
        <MiniMap
          nodeColor={(n) => {
            const raw = incident.nodes.find((item) => item.id === n.id);
            if (!raw) return '#334d4a';
            return getNodeColors(raw.nodeType, raw.severity).badge;
          }}
          maskColor="rgba(232, 236, 235, 0.7)"
        />
      </ReactFlow>
    </div>
  );
};
