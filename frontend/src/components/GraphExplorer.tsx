import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ReactFlow,
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  Handle,
  Position,
  MarkerType,
  useNodesState,
  useEdgesState,
  type Node,
  type Edge,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Box,
  Code2,
  Cpu,
  FileCode2,
  Flame,
  GitBranch,
  Info,
  Layers,
  Maximize2,
  Minimize2,
  Moon,
  Network,
  ShieldCheck,
  Sparkles,
  Sun,
  Table as TableIcon,
  X,
} from 'lucide-react';
import { Badge } from './ui/Badge';

export interface ExplorerRawNode {
  id: string;
  label?: string;
  name?: string;
  code?: string;
  path?: string | null;
  line?: number | null;
  role?: string;
  is_source?: boolean;
  is_sink?: boolean;
  is_tainted?: boolean;
  is_sanitized?: boolean;
  source_category?: string | null;
  sink_category?: string | null;
  taint_distance?: number;
  [key: string]: any;
}

export interface ExplorerRawEdge {
  source: string;
  target: string;
  label?: string;
  layer?: string;
  var?: string | null;
  on_attack_path?: boolean;
  [key: string]: any;
}

interface GraphExplorerProps {
  nodes: ExplorerRawNode[];
  edges: ExplorerRawEdge[];
  graphType?: string;
  height?: number;
  defaultDirection?: 'TB' | 'LR';
  emptyMessage?: string;
}

type VisualRole = 'source' | 'sink' | 'sanitizer' | 'tainted' | 'method' | 'call' | 'file' | 'statement';

function resolveVisualRole(n: ExplorerRawNode): VisualRole {
  if (n.is_source || n.role === 'source') return 'source';
  if (n.is_sink || n.role === 'sink') return 'sink';
  if (n.is_sanitized || n.role === 'sanitizer') return 'sanitizer';
  if (n.is_tainted || n.role === 'tainted' || n.role === 'propagation') return 'tainted';
  const lbl = (n.label || '').toUpperCase();
  if (lbl === 'METHOD' || lbl === 'FUNCTIONDEF' || lbl === 'ASYNCFUNCTIONDEF' || lbl === 'PARAM') {
    return 'method';
  }
  if (lbl === 'CALL') return 'call';
  if (lbl === 'SOURCE_FILE') return 'file';
  return 'statement';
}

const ROLE_STYLES: Record<
  VisualRole,
  {
    border: string;
    bg: string;
    iconBg: string;
    iconColor: string;
    badgeColor: string;
    minimap: string;
    tag: string;
  }
> = {
  source: {
    border: 'border-emerald-500/60',
    bg: 'bg-[#0f1715]/95',
    iconBg: 'bg-emerald-500/20',
    iconColor: 'text-emerald-400',
    badgeColor: 'bg-emerald-500 text-slate-950',
    minimap: '#10b981',
    tag: 'SOURCE',
  },
  sink: {
    border: 'border-rose-500/70',
    bg: 'bg-[#1a1014]/95',
    iconBg: 'bg-rose-500/20',
    iconColor: 'text-rose-400',
    badgeColor: 'bg-rose-500 text-white',
    minimap: '#f43f5e',
    tag: 'SINK',
  },
  sanitizer: {
    border: 'border-cyan-500/60',
    bg: 'bg-[#0f161a]/95',
    iconBg: 'bg-cyan-500/20',
    iconColor: 'text-cyan-400',
    badgeColor: 'bg-cyan-500 text-slate-950',
    minimap: '#06b6d4',
    tag: 'SANITIZER',
  },
  tainted: {
    border: 'border-amber-500/60',
    bg: 'bg-[#18140e]/95',
    iconBg: 'bg-amber-500/20',
    iconColor: 'text-amber-400',
    badgeColor: 'bg-amber-500 text-slate-950',
    minimap: '#f59e0b',
    tag: 'TAINTED',
  },
  method: {
    border: 'border-violet-500/50',
    bg: 'bg-[#13121c]/95',
    iconBg: 'bg-violet-500/20',
    iconColor: 'text-violet-400',
    badgeColor: 'bg-violet-500 text-white',
    minimap: '#8b5cf6',
    tag: 'METHOD',
  },
  call: {
    border: 'border-sky-500/50',
    bg: 'bg-[#10141d]/95',
    iconBg: 'bg-sky-500/20',
    iconColor: 'text-sky-400',
    badgeColor: 'bg-sky-500 text-slate-950',
    minimap: '#0ea5e9',
    tag: 'CALL',
  },
  file: {
    border: 'border-indigo-500/50',
    bg: 'bg-[#11131e]/95',
    iconBg: 'bg-indigo-500/20',
    iconColor: 'text-indigo-400',
    badgeColor: 'bg-indigo-500 text-white',
    minimap: '#6366f1',
    tag: 'FILE',
  },
  statement: {
    border: 'border-slate-700/80',
    bg: 'bg-[#12131a]/95',
    iconBg: 'bg-slate-700/40',
    iconColor: 'text-slate-300',
    badgeColor: 'bg-slate-600 text-white',
    minimap: '#64748b',
    tag: 'STMT',
  },
};

type PillNodeData = {
  raw: ExplorerRawNode;
  role: VisualRole;
  degree: number;
  highlighted: boolean;
  dimmed: boolean;
  whiteboard: boolean;
  groupedItems?: ExplorerRawNode[];
};

type ColumnHeaderData = {
  title: string;
  count: number;
  whiteboard?: boolean;
};

function RoleIcon({ role, className }: { role: VisualRole; className?: string }) {
  switch (role) {
    case 'source':
      return <Sparkles className={className} />;
    case 'sink':
      return <Flame className={className} />;
    case 'sanitizer':
      return <ShieldCheck className={className} />;
    case 'tainted':
      return <GitBranch className={className} />;
    case 'method':
      return <Cpu className={className} />;
    case 'call':
      return <Code2 className={className} />;
    case 'file':
      return <FileCode2 className={className} />;
    default:
      return <Box className={className} />;
  }
}

function ColumnHeaderNode({ data }: NodeProps<Node<ColumnHeaderData>>) {
  return (
    <div className="pointer-events-none select-none flex items-center justify-center">
      <div className="px-3.5 py-1 rounded-full bg-violet-600/90 border border-violet-400/50 text-[11px] font-semibold text-white shadow-lg shadow-violet-950/50 flex items-center gap-1.5">
        <span>{data.title}</span>
        <span className="px-1.5 py-0.2 rounded-full bg-black/30 text-[10px] font-mono text-violet-100">
          {data.count}
        </span>
      </div>
    </div>
  );
}

function PillGraphNode({ data, selected }: NodeProps<Node<PillNodeData>>) {
  const { raw, role, degree, highlighted, dimmed, whiteboard, groupedItems } = data;
  const style = ROLE_STYLES[role];

  // Grouped cluster card (inspired by the dotted capability blocks in reference UI)
  if (groupedItems && groupedItems.length > 0) {
    return (
      <div
        className={`relative w-[248px] rounded-2xl border px-3.5 py-3 transition-all duration-200 backdrop-blur-md ${whiteboard
          ? highlighted
            ? 'border-violet-500 bg-white shadow-[0_6px_24px_rgba(124,58,237,0.22)]'
            : 'border-slate-200 bg-white/95 shadow-sm'
          : highlighted
            ? 'border-violet-400 bg-[#1a1528]/95 shadow-[0_0_24px_rgba(167,139,250,0.35)]'
            : 'border-slate-700/80 bg-[#12131b]/95 shadow-lg'
          } ${dimmed ? 'opacity-25' : 'opacity-100'}`}
      >
        <Handle type="target" position={Position.Left} className="!w-2 !h-2 !bg-violet-500 !border-white" />
        <div className="flex items-center justify-between gap-2 mb-2">
          <span className={`text-[11px] font-semibold truncate ${whiteboard ? 'text-slate-800' : 'text-slate-200'}`}>
            {raw.name || 'Statement Cluster'}
          </span>
          <span
            className={`px-1.5 py-0.5 rounded-full text-[10px] font-mono ${whiteboard ? 'bg-slate-100 text-slate-700' : 'bg-slate-800 text-slate-300'
              }`}
          >
            {groupedItems.length}
          </span>
        </div>
        <div className="grid grid-cols-8 gap-1.5">
          {groupedItems.slice(0, 24).map((item, idx) => {
            const r = resolveVisualRole(item);
            const dotColor =
              r === 'sink'
                ? 'bg-rose-500'
                : r === 'source'
                  ? 'bg-emerald-500'
                  : r === 'tainted'
                    ? 'bg-amber-500'
                    : r === 'call'
                      ? 'bg-sky-500'
                      : whiteboard
                        ? 'bg-slate-300'
                        : 'bg-slate-600';
            return (
              <span
                key={item.id || idx}
                title={`L${item.line ?? '?'}: ${item.code || item.label || item.id}`}
                className={`w-3.5 h-3.5 rounded-full ${dotColor} opacity-90 hover:opacity-100 hover:scale-125 transition-transform`}
              />
            );
          })}
        </div>
        <div className={`mt-2 text-[10px] font-mono truncate ${whiteboard ? 'text-slate-500' : 'text-slate-400'}`}>
          {raw.code || 'Click to inspect grouped nodes'}
        </div>
        <Handle type="source" position={Position.Right} className="!w-2 !h-2 !bg-violet-500 !border-white" />
      </div>
    );
  }

  const title =
    raw.name ||
    (raw.label === 'SOURCE_FILE' ? raw.path?.split('/').pop() : undefined) ||
    (raw.code ? raw.code.slice(0, 32) : undefined) ||
    raw.label ||
    raw.id;

  const subtitle = raw.path
    ? `${raw.path.split('/').slice(-1)[0]}${raw.line != null ? `:${raw.line}` : ''}`
    : raw.code || raw.label || '';

  return (
    <div
      className={`relative w-[228px] rounded-full border px-3 py-2 transition-all duration-200 backdrop-blur-md ${whiteboard
        ? highlighted || selected
          ? 'border-violet-500 bg-white shadow-[0_8px_24px_rgba(124,58,237,0.25)] ring-2 ring-violet-400/50'
          : 'border-slate-200/90 bg-white/95 shadow-[0_2px_10px_rgba(15,23,42,0.06)] hover:border-violet-400'
        : highlighted || selected
          ? 'border-violet-400 bg-[#1a1428]/95 shadow-[0_0_24px_rgba(167,139,250,0.45)] ring-1 ring-violet-400/60'
          : `${style.border} ${style.bg} shadow-md hover:border-violet-400/70`
        } ${dimmed ? 'opacity-25' : 'opacity-100'}`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className={`!w-2 !h-2 !bg-violet-500 ${whiteboard ? '!border-white' : '!border-slate-950'}`}
      />

      {/* Top-right degree / alert pill */}
      {(degree > 0 || role === 'sink' || role === 'source') && (
        <span
          className={`absolute -top-1.5 -right-1 min-w-[18px] h-[18px] px-1 rounded-full text-[9px] font-bold flex items-center justify-center shadow ${role === 'sink'
            ? 'bg-rose-500 text-white'
            : role === 'source'
              ? 'bg-emerald-500 text-white'
              : whiteboard
                ? 'bg-slate-700 text-white'
                : 'bg-slate-700 text-slate-200 border border-slate-600'
            }`}
        >
          {degree > 0 ? degree : style.tag[0]}
        </span>
      )}

      <div className="flex items-center gap-2.5">
        <div
          className={`w-7 h-7 rounded-full shrink-0 flex items-center justify-center ${whiteboard ? style.iconBg.replace('/20', '/15').replace('/40', '/15') : style.iconBg
            } ${whiteboard
              ? role === 'statement'
                ? 'text-slate-600'
                : style.iconColor.replace('-400', '-600').replace('-300', '-600')
              : style.iconColor
            }`}
        >
          <RoleIcon role={role} className="w-3.5 h-3.5" />
        </div>

        <div className="min-w-0 flex-1">
          <div
            className={`text-[11px] font-semibold truncate ${whiteboard ? 'text-slate-900' : 'text-slate-100'}`}
            title={String(title)}
          >
            {String(title)}
          </div>
          <div
            className={`text-[10px] font-mono truncate ${whiteboard ? 'text-slate-500' : 'text-slate-400'}`}
            title={raw.code || subtitle}
          >
            {subtitle || style.tag}
          </div>
        </div>
      </div>

      <Handle
        type="source"
        position={Position.Right}
        className={`!w-2 !h-2 !bg-violet-500 ${whiteboard ? '!border-white' : '!border-slate-950'}`}
      />
    </div>
  );
}

const nodeTypes = {
  pillNode: PillGraphNode,
  columnHeader: ColumnHeaderNode,
};

interface ColumnBucket {
  key: string;
  title: string;
  nodes: ExplorerRawNode[];
}

function buildCfgBasicBlocks(
  rawNodes: ExplorerRawNode[],
  rawEdges: ExplorerRawEdge[]
): { nodes: ExplorerRawNode[]; edges: ExplorerRawEdge[] } {
  const fileNodes = rawNodes.filter((n) => (n.label || '').toUpperCase() === 'SOURCE_FILE');
  const stmts = rawNodes
    .filter((n) => (n.label || '').toUpperCase() !== 'SOURCE_FILE')
    .sort((a, b) => (a.line ?? 0) - (b.line ?? 0));

  if (stmts.length === 0) return { nodes: rawNodes, edges: rawEdges };

  const isBoundary = (code: string) =>
    /^\s*(?:export\s+)?(?:async\s+)?(?:function\b|if\b|else\b|for\b|while\b|switch\b|try\b|catch\b|return\b|throw\b)|=>\s*\{/.test(
      code
    );

  const classifyBlock = (chunk: ExplorerRawNode[]): { label: string; name: string } => {
    const firstCode = (chunk[0]?.code || '').trim();
    const firstLine = chunk[0]?.line ?? '?';
    const lastLine = chunk[chunk.length - 1]?.line ?? firstLine;
    const range = firstLine === lastLine ? `L${firstLine}` : `L${firstLine}–L${lastLine}`;

    if (/\b(?:function|=>)\b/.test(firstCode)) return { label: 'METHOD', name: `${range}: ${firstCode.slice(0, 28)}` };
    if (/^\s*(?:if|else|switch)\b/.test(firstCode)) return { label: 'CALL', name: `Branch ${range}` };
    if (/^\s*(?:for|while)\b|\.(?:map|forEach)\(/.test(firstCode)) return { label: 'TAINTED', name: `Loop ${range}` };
    if (/^\s*(?:return|throw)\b/.test(firstCode)) return { label: 'SANITIZER', name: `Exit ${range}` };
    return { label: 'BLOCK', name: `Block ${range}` };
  };

  // Partition into basic blocks (target ~12-16 blocks total so graph fits comfortably)
  const targetMaxPerBlock = Math.max(4, Math.ceil(stmts.length / 14));
  const chunks: ExplorerRawNode[][] = [];
  let current: ExplorerRawNode[] = [];

  for (const s of stmts) {
    const code = s.code || '';
    if (current.length > 0 && (isBoundary(code) || current.length >= targetMaxPerBlock)) {
      chunks.push(current);
      current = [];
    }
    current.push(s);
  }
  if (current.length > 0) chunks.push(current);

  const blockNodes: ExplorerRawNode[] = [...fileNodes];
  const blockEdges: ExplorerRawEdge[] = [];

  let prevId: string | null = fileNodes[0] ? String(fileNodes[0].id) : null;
  chunks.forEach((chunk, idx) => {
    const { label, name } = classifyBlock(chunk);
    const bid = `__cfg_block_${idx}`;
    const previewLines = chunk
      .slice(0, 8)
      .map((c) => `L${c.line ?? '?'}: ${c.code || c.label || ''}`)
      .join('\n');

    blockNodes.push({
      id: bid,
      label,
      name,
      code: chunk[0]?.code || `${chunk.length} statements`,
      fullBlockCode: previewLines + (chunk.length > 8 ? `\n... (+${chunk.length - 8} more lines)` : ''),
      path: chunk[0]?.path,
      line: chunk[0]?.line,
      _cfgStage: Math.floor(idx / 3) + 1,
      role: label === 'TAINTED' ? 'tainted' : label === 'SANITIZER' ? 'sanitizer' : undefined,
    });

    if (prevId) {
      blockEdges.push({
        source: prevId,
        target: bid,
        label: 'CFG',
        layer: 'CFG',
      });
    }
    prevId = bid;
  });

  return { nodes: blockNodes, edges: blockEdges };
}

function buildColumnarLayout(
  rawNodes: ExplorerRawNode[],
  rawEdges: ExplorerRawEdge[],
  compactMode: boolean,
  connectedOnly: boolean,
  whiteboard: boolean,
  graphType?: string
): {
  nodes: Node<PillNodeData | ColumnHeaderData>[];
  edges: Edge[];
  adjacency: Map<string, Set<string>>;
  hiddenOrphanCount: number;
} {
  // Filter / cluster raw statement noise in compactMode so graphs stay cleanly viewable
  const hasTaintRoles = rawNodes.some(
    (n) => n.is_source || n.is_sink || n.is_sanitized || n.role === 'source' || n.role === 'sink'
  );

  const isCfgLike =
    graphType === 'CFG' ||
    (!hasTaintRoles &&
      rawEdges.length > 0 &&
      rawEdges.every((e) => (e.label || e.layer || '').toUpperCase() === 'CFG'));

  // Deduplicate edges first so we know which nodes are actually connected
  const allIdSet = new Set(rawNodes.map((n) => String(n.id)));
  const connectedIds = new Set<string>();
  for (const e of rawEdges) {
    const src = String(e.source);
    const tgt = String(e.target);
    if (allIdSet.has(src) && allIdSet.has(tgt) && src !== tgt) {
      connectedIds.add(src);
      connectedIds.add(tgt);
    }
  }

  let workingNodes = [...rawNodes];
  let workingEdges = [...rawEdges];
  let hiddenOrphanCount = 0;
  const clusterGroups = new Map<string, ExplorerRawNode[]>();

  // Dedicated Control-Flow Basic Block grouping when viewing CFG in compact mode
  if (isCfgLike && compactMode && rawNodes.length > 10) {
    const cfgData = buildCfgBasicBlocks(rawNodes, rawEdges);
    workingNodes = cfgData.nodes;
    workingEdges = cfgData.edges;
  } else if (hasTaintRoles && connectedOnly && connectedIds.size > 0) {
    // For taint graphs with edges, hide disconnected orphan sources/sanitizers by default
    const filtered = rawNodes.filter((n) => connectedIds.has(String(n.id)));
    hiddenOrphanCount = rawNodes.length - filtered.length;
    workingNodes = filtered;
  }

  if (compactMode && !hasTaintRoles && rawNodes.length > 18) {
    const primaryNodes: ExplorerRawNode[] = [];
    const stmtNodes: ExplorerRawNode[] = [];
    for (const n of rawNodes) {
      const role = resolveVisualRole(n);
      if (role === 'statement') {
        stmtNodes.push(n);
      } else {
        primaryNodes.push(n);
      }
    }

    if (primaryNodes.length >= 3 && stmtNodes.length > 8) {
      // Group statements into chunks of up to 24 per cluster card (max 3 clusters)
      const clusterSize = Math.max(8, Math.ceil(stmtNodes.length / 3));
      const stmtToCluster = new Map<string, string>();
      const clusterNodes: ExplorerRawNode[] = [];

      for (let i = 0; i < stmtNodes.length; i += clusterSize) {
        const chunk = stmtNodes.slice(i, i + clusterSize);
        const firstLine = chunk[0]?.line ?? i + 1;
        const lastLine = chunk[chunk.length - 1]?.line ?? i + chunk.length;
        const cid = `__cluster_${i}`;
        clusterGroups.set(cid, chunk);
        for (const item of chunk) {
          stmtToCluster.set(String(item.id), cid);
        }
        clusterNodes.push({
          id: cid,
          label: 'STATEMENT_CLUSTER',
          name: `Statements L${firstLine}–L${lastLine}`,
          code: `${chunk.length} statements grouped`,
          path: chunk[0]?.path,
          line: firstLine,
        });
      }

      workingNodes = [...primaryNodes, ...clusterNodes];
      workingEdges = rawEdges.map((e) => ({
        ...e,
        source: stmtToCluster.get(String(e.source)) || String(e.source),
        target: stmtToCluster.get(String(e.target)) || String(e.target),
      }));
    }
  }

  // Build deduplicated edges & degree count
  const workingIdSet = new Set(workingNodes.map((n) => String(n.id)));
  const dedupEdges: ExplorerRawEdge[] = [];
  const seenEdge = new Set<string>();
  const degreeMap = new Map<string, number>();
  const adjacency = new Map<string, Set<string>>();

  for (const e of workingEdges) {
    const src = String(e.source);
    const tgt = String(e.target);
    if (!workingIdSet.has(src) || !workingIdSet.has(tgt) || src === tgt) continue;
    const key = `${src}->${tgt}`;
    if (seenEdge.has(key)) continue;
    seenEdge.add(key);
    dedupEdges.push(e);
    degreeMap.set(src, (degreeMap.get(src) || 0) + 1);
    degreeMap.set(tgt, (degreeMap.get(tgt) || 0) + 1);
    if (!adjacency.has(src)) adjacency.set(src, new Set());
    if (!adjacency.has(tgt)) adjacency.set(tgt, new Set());
    adjacency.get(src)!.add(tgt);
    adjacency.get(tgt)!.add(src);
  }

  // Assign nodes to semantic swimlane columns
  const useCfgStages = isCfgLike && compactMode && workingNodes.some((n) => n._cfgStage != null);
  let buckets: ColumnBucket[];

  if (useCfgStages) {
    const stageMap = new Map<number, ExplorerRawNode[]>();
    for (const n of workingNodes) {
      const stage = (n.label || '').toUpperCase() === 'SOURCE_FILE' ? 0 : Number(n._cfgStage || 1);
      if (!stageMap.has(stage)) stageMap.set(stage, []);
      stageMap.get(stage)!.push(n);
    }
    buckets = Array.from(stageMap.keys())
      .sort((a, b) => a - b)
      .map((stage) => ({
        key: `cfg_stage_${stage}`,
        title: stage === 0 ? 'Entry' : `Flow Stage ${stage}`,
        nodes: stageMap.get(stage)!,
      }));
  } else {
    buckets = hasTaintRoles
      ? [
        { key: 'source', title: 'Taint Sources', nodes: [] },
        { key: 'tainted', title: 'Propagation Steps', nodes: [] },
        { key: 'sanitizer', title: 'Sanitizers', nodes: [] },
        { key: 'sink', title: 'Execution Sinks', nodes: [] },
      ]
      : [
        { key: 'file', title: 'Source Files', nodes: [] },
        { key: 'method', title: 'Methods & Params', nodes: [] },
        { key: 'call', title: 'Calls & APIs', nodes: [] },
        { key: 'statement', title: 'Statements & Blocks', nodes: [] },
      ];

    const bucketMap = new Map(buckets.map((b) => [b.key, b]));

    for (const n of workingNodes) {
      const role = resolveVisualRole(n);
      if (hasTaintRoles) {
        if (role === 'source') bucketMap.get('source')!.nodes.push(n);
        else if (role === 'sink') bucketMap.get('sink')!.nodes.push(n);
        else if (role === 'sanitizer') bucketMap.get('sanitizer')!.nodes.push(n);
        else bucketMap.get('tainted')!.nodes.push(n);
      } else {
        if (role === 'file') bucketMap.get('file')!.nodes.push(n);
        else if (role === 'method') bucketMap.get('method')!.nodes.push(n);
        else if (role === 'call') bucketMap.get('call')!.nodes.push(n);
        else bucketMap.get('statement')!.nodes.push(n);
      }
    }
  }

  // Remove empty columns and sort nodes inside each column by line number,
  // then apply barycenter ordering across subsequent columns to minimize edge crossings
  const activeBuckets = buckets.filter((b) => b.nodes.length > 0);
  for (const b of activeBuckets) {
    b.nodes.sort((a, bNode) => {
      const da = a.taint_distance ?? 999;
      const db = bNode.taint_distance ?? 999;
      if (hasTaintRoles && da !== db) return da - db;
      return (a.line ?? 0) - (bNode.line ?? 0);
    });
  }

  // Barycenter sweep: order column i based on connected nodes in column i-1
  const incomingFromPrev = new Map<string, string[]>();
  for (const e of dedupEdges) {
    const src = String(e.source);
    const tgt = String(e.target);
    if (!incomingFromPrev.has(tgt)) incomingFromPrev.set(tgt, []);
    incomingFromPrev.get(tgt)!.push(src);
  }
  for (let colIdx = 1; colIdx < activeBuckets.length; colIdx++) {
    const prevOrder = new Map<string, number>();
    activeBuckets[colIdx - 1].nodes.forEach((n, idx) => prevOrder.set(String(n.id), idx));
    activeBuckets[colIdx].nodes.sort((a, b) => {
      const aParents = (incomingFromPrev.get(String(a.id)) || []).filter((pid) => prevOrder.has(pid));
      const bParents = (incomingFromPrev.get(String(b.id)) || []).filter((pid) => prevOrder.has(pid));
      const aScore =
        aParents.length > 0
          ? aParents.reduce((sum, pid) => sum + prevOrder.get(pid)!, 0) / aParents.length
          : 9999 + (a.line ?? 0);
      const bScore =
        bParents.length > 0
          ? bParents.reduce((sum, pid) => sum + prevOrder.get(pid)!, 0) / bParents.length
          : 9999 + (b.line ?? 0);
      return aScore - bScore;
    });
  }

  // Position nodes into compact wrapped columns so canvas height & width stay balanced
  const MAX_ROWS_PER_SUBCOL = 6;
  const COL_X_GAP = 320;
  const SUBCOL_X_GAP = 250;
  const ROW_Y_GAP = 88;
  const HEADER_Y = 20;
  const START_Y = 82;

  const flowNodes: Node<PillNodeData | ColumnHeaderData>[] = [];
  let cursorX = 40;

  // Find max height across columns so shorter columns are vertically centered
  const maxRowsInAnyCol = Math.max(
    1,
    ...activeBuckets.map((b) => Math.min(MAX_ROWS_PER_SUBCOL, b.nodes.length))
  );
  const totalCanvasSpanY = maxRowsInAnyCol * ROW_Y_GAP;

  for (const bucket of activeBuckets) {
    const subColCount = Math.ceil(bucket.nodes.length / MAX_ROWS_PER_SUBCOL);
    const bucketWidth = (subColCount - 1) * SUBCOL_X_GAP + 228;

    // Column Header Pill centered above its sub-columns
    flowNodes.push({
      id: `__col_header_${bucket.key}`,
      type: 'columnHeader',
      draggable: false,
      selectable: false,
      position: {
        x: cursorX + bucketWidth / 2 - 70,
        y: HEADER_Y,
      },
      data: {
        title: bucket.title,
        count: bucket.nodes.length,
      },
    });

    bucket.nodes.forEach((n, idx) => {
      const subCol = Math.floor(idx / MAX_ROWS_PER_SUBCOL);
      const row = idx % MAX_ROWS_PER_SUBCOL;
      const itemsInThisSubCol = Math.min(
        MAX_ROWS_PER_SUBCOL,
        bucket.nodes.length - subCol * MAX_ROWS_PER_SUBCOL
      );
      const subColHeight = itemsInThisSubCol * ROW_Y_GAP;
      const offsetY = START_Y + Math.max(0, (totalCanvasSpanY - subColHeight) / 2);

      const id = String(n.id);
      flowNodes.push({
        id,
        type: 'pillNode',
        position: {
          x: cursorX + subCol * SUBCOL_X_GAP,
          y: offsetY + row * ROW_Y_GAP,
        },
        data: {
          raw: n,
          role: resolveVisualRole(n),
          degree: degreeMap.get(id) || 0,
          highlighted: false,
          dimmed: false,
          whiteboard,
          groupedItems: clusterGroups.get(id),
        },
      });
    });

    cursorX += bucketWidth + (COL_X_GAP - 228);
  }

  const flowEdges: Edge[] = dedupEdges.map((e, idx) => {
    const lbl = e.label || e.layer || '';
    const isAttack = Boolean(e.on_attack_path);
    const isTaint =
      isAttack || lbl === 'REACHING_DEF' || lbl === 'ARGUMENT' || lbl === 'TAINT_FLOW' || lbl === 'DFG';

    const stroke = isAttack ? '#a855f7' : isTaint ? '#f59e0b' : '#475569';

    return {
      id: `e-${idx}-${e.source}-${e.target}`,
      source: String(e.source),
      target: String(e.target),
      type: 'default', // Smooth curved Bezier lines like the reference graph
      animated: isAttack,
      style: {
        stroke,
        strokeWidth: isAttack ? 2.6 : isTaint ? 1.8 : 1.25,
        opacity: isAttack ? 0.95 : isTaint ? 0.75 : 0.42,
      },
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color: stroke,
        width: 14,
        height: 14,
      },
      data: {
        label: e.var ? `${lbl} (${e.var})` : lbl,
        isAttack,
        isTaint,
      },
    };
  });

  return { nodes: flowNodes, edges: flowEdges, adjacency, hiddenOrphanCount };
}

export const GraphExplorer: React.FC<GraphExplorerProps> = ({
  nodes: rawNodes,
  edges: rawEdges,
  graphType,
  height = 540,
  emptyMessage = 'No graph nodes available to render.',
}) => {
  const [compactMode, setCompactMode] = useState(true);
  const [connectedOnly, setConnectedOnly] = useState(true);
  const [whiteboard, setWhiteboard] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [viewMode, setViewMode] = useState<'graph' | 'table'>('graph');
  const [focusedNodeId, setFocusedNodeId] = useState<string | null>(null);
  const [selectedRawNode, setSelectedRawNode] = useState<ExplorerRawNode | null>(null);

  useEffect(() => {
    if (!isFullscreen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setIsFullscreen(false);
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isFullscreen]);

  const hasTaintNodes = useMemo(
    () =>
      rawNodes.some(
        (n) => n.is_source || n.is_sink || n.is_sanitized || n.role === 'source' || n.role === 'sink'
      ),
    [rawNodes]
  );

  const layout = useMemo(
    () => buildColumnarLayout(rawNodes, rawEdges, compactMode, connectedOnly, whiteboard, graphType),
    [rawNodes, rawEdges, compactMode, connectedOnly, whiteboard, graphType]
  );

  const [nodes, setNodes, onNodesChange] = useNodesState(layout.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(layout.edges);

  // Recompute highlight & dim states whenever layout or focusedNodeId changes
  useEffect(() => {
    const connected = focusedNodeId ? layout.adjacency.get(focusedNodeId) : null;

    setNodes(
      layout.nodes.map((n) => {
        if (n.type === 'columnHeader') return n;
        const isSelf = n.id === focusedNodeId;
        const isNeighbor = Boolean(connected && connected.has(n.id));
        const highlighted = isSelf || isNeighbor;
        const dimmed = Boolean(focusedNodeId && !highlighted);
        return {
          ...n,
          data: {
            ...(n.data as PillNodeData),
            highlighted,
            dimmed,
            whiteboard,
          },
        };
      })
    );

    setEdges(
      layout.edges.map((e) => {
        const edgeMeta = (e.data || {}) as { isAttack?: boolean; isTaint?: boolean };
        const touchesFocus =
          focusedNodeId != null && (e.source === focusedNodeId || e.target === focusedNodeId);

        const baseStroke = edgeMeta.isAttack
          ? '#7c3aed'
          : edgeMeta.isTaint
            ? '#d97706'
            : whiteboard
              ? '#94a3b8'
              : '#475569';
        const stroke = touchesFocus ? (whiteboard ? '#7c3aed' : '#c084fc') : baseStroke;

        return {
          ...e,
          animated: touchesFocus || Boolean(edgeMeta.isAttack),
          style: {
            stroke,
            strokeWidth: touchesFocus ? 3 : edgeMeta.isAttack ? 2.4 : 1.35,
            opacity: focusedNodeId
              ? touchesFocus
                ? 1
                : 0.16
              : edgeMeta.isAttack
                ? 0.95
                : whiteboard
                  ? 0.65
                  : 0.45,
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: stroke,
            width: 14,
            height: 14,
          },
        };
      })
    );
  }, [layout, focusedNodeId, whiteboard, setNodes, setEdges]);

  useEffect(() => {
    setFocusedNodeId(null);
    setSelectedRawNode(null);
  }, [rawNodes, rawEdges]);

  const onNodeClick = useCallback((_: React.MouseEvent, node: Node) => {
    if (node.type === 'columnHeader') return;
    const d = node.data as PillNodeData;
    setFocusedNodeId((prev) => (prev === node.id ? null : node.id));
    setSelectedRawNode(d.raw);
  }, []);

  const onNodeMouseEnter = useCallback((_: React.MouseEvent, node: Node) => {
    if (node.type === 'columnHeader' || selectedRawNode) return;
    setFocusedNodeId(node.id);
  }, [selectedRawNode]);

  const onNodeMouseLeave = useCallback(() => {
    if (selectedRawNode) return;
    setFocusedNodeId(null);
  }, [selectedRawNode]);

  if (!rawNodes || rawNodes.length === 0) {
    return (
      <div
        style={{ height }}
        className="flex flex-col items-center justify-center rounded-xl border border-border/60 bg-[#0b0c10] text-xs text-muted-foreground p-6 text-center"
      >
        <Info className="w-6 h-6 mb-2 opacity-50" />
        <p>{emptyMessage}</p>
      </div>
    );
  }

  return (
    <div
      style={isFullscreen ? { height: '100vh' } : { height }}
      className={`${isFullscreen ? 'fixed inset-0 z-50 rounded-none' : 'relative w-full rounded-xl'
        } border overflow-hidden shadow-xl transition-colors ${whiteboard
          ? 'border-slate-300 bg-[#f8fafc]'
          : 'border-slate-800/90 bg-[#0b0c11]'
        }`}
    >
      {/* Top Floating Bar */}
      <div className="absolute top-3 left-3 right-3 z-10 flex items-center justify-between gap-2 pointer-events-none">
        <div
          className={`pointer-events-auto flex items-center gap-1.5 rounded-lg border backdrop-blur-md p-1 shadow-md ${whiteboard
            ? 'border-slate-200 bg-white/95'
            : 'border-slate-800 bg-[#12131b]/95'
            }`}
        >
          {hasTaintNodes ? (
            <button
              type="button"
              onClick={() => setConnectedOnly((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-medium transition-colors ${connectedOnly
                ? 'bg-violet-600 text-white'
                : whiteboard
                  ? 'text-slate-700 hover:bg-slate-100'
                  : 'text-slate-300 hover:bg-slate-800'
                }`}
            >
              <Layers className="w-3 h-3" />
              {connectedOnly
                ? `Connected Flows${layout.hiddenOrphanCount > 0 ? ` (${layout.hiddenOrphanCount} unconnected hidden)` : ''}`
                : 'Showing All Detections'}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => setCompactMode((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-medium transition-colors ${compactMode
                ? 'bg-violet-600 text-white'
                : whiteboard
                  ? 'text-slate-700 hover:bg-slate-100'
                  : 'text-slate-300 hover:bg-slate-800'
                }`}
            >
              <Layers className="w-3 h-3" />
              {compactMode ? 'Clustered View' : 'Expanded Nodes'}
            </button>
          )}

          {focusedNodeId && (
            <button
              type="button"
              onClick={() => {
                setFocusedNodeId(null);
                setSelectedRawNode(null);
              }}
              className={`inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] ${whiteboard ? 'text-violet-700 hover:bg-slate-100' : 'text-violet-300 hover:bg-slate-800'
                }`}
            >
              <X className="w-3 h-3" /> Clear Focus
            </button>
          )}
        </div>

        <div className="pointer-events-auto flex items-center gap-2">
          {/* Fullscreen Toggle */}
          <button
            type="button"
            onClick={() => setIsFullscreen((f) => !f)}
            title={isFullscreen ? 'Exit Fullscreen (Esc)' : 'Fullscreen View'}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-medium backdrop-blur-md shadow-md transition-colors ${whiteboard
              ? 'border-slate-200 bg-white/95 text-slate-700 hover:bg-slate-100'
              : 'border-slate-800 bg-[#12131b]/95 text-slate-200 hover:bg-slate-800'
              }`}
          >
            {isFullscreen ? (
              <>
                <Minimize2 className="w-3.5 h-3.5 text-violet-400" /> Exit Fullscreen
              </>
            ) : (
              <>
                <Maximize2 className="w-3.5 h-3.5 text-violet-400" /> Fullscreen
              </>
            )}
          </button>

          {/* Whiteboard / Dark Board Toggle */}
          <button
            type="button"
            onClick={() => setWhiteboard((w) => !w)}
            title={whiteboard ? 'Switch to Dark Board' : 'Switch to Dotted Whiteboard'}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-medium backdrop-blur-md shadow-md transition-colors ${whiteboard
              ? 'border-slate-200 bg-white/95 text-slate-700 hover:bg-slate-100'
              : 'border-slate-800 bg-[#12131b]/95 text-slate-200 hover:bg-slate-800'
              }`}
          >
            {whiteboard ? <Moon className="w-3.5 h-3.5 text-slate-600" /> : <Sun className="w-3.5 h-3.5 text-amber-400" />}
            {whiteboard ? 'Dark' : 'Whiteboard'}
          </button>

          {/* Table / Graph Toggle */}
          <div
            className={`flex items-center gap-1 rounded-lg border backdrop-blur-md p-1 shadow-md ${whiteboard
              ? 'border-slate-200 bg-white/95'
              : 'border-slate-800 bg-[#12131b]/95'
              }`}
          >
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-medium transition-colors ${viewMode === 'table'
                ? whiteboard
                  ? 'bg-slate-900 text-white'
                  : 'bg-slate-800 text-white'
                : whiteboard
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-slate-200'
                }`}
            >
              <TableIcon className="w-3 h-3" /> Table
            </button>
            <button
              type="button"
              onClick={() => setViewMode('graph')}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-medium transition-colors ${viewMode === 'graph'
                ? 'bg-violet-600 text-white'
                : whiteboard
                  ? 'text-slate-600 hover:text-slate-900'
                  : 'text-slate-400 hover:text-slate-200'
                }`}
            >
              <Network className="w-3 h-3" /> Graph
            </button>
          </div>
        </div>
      </div>

      {viewMode === 'table' ? (
        <div className="h-full overflow-auto pt-14 px-4 pb-4">
          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                <th className="py-2 px-2">Role / Label</th>
                <th className="py-2 px-2">Name / Code</th>
                <th className="py-2 px-2">File</th>
                <th className="py-2 px-2">Line</th>
              </tr>
            </thead>
            <tbody>
              {rawNodes.map((n) => {
                const role = resolveVisualRole(n);
                return (
                  <tr
                    key={n.id}
                    onClick={() => {
                      setSelectedRawNode(n);
                      setFocusedNodeId(String(n.id));
                      setViewMode('graph');
                    }}
                    className="border-b border-slate-800/50 hover:bg-slate-900/80 cursor-pointer"
                  >
                    <td className="py-1.5 px-2">
                      <span
                        className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${ROLE_STYLES[role].iconBg} ${ROLE_STYLES[role].iconColor}`}
                      >
                        {n.label || ROLE_STYLES[role].tag}
                      </span>
                    </td>
                    <td className="py-1.5 px-2 text-slate-200 max-w-md truncate">
                      {n.name || n.code || n.id}
                    </td>
                    <td className="py-1.5 px-2 text-slate-400 truncate max-w-xs">{n.path || '—'}</td>
                    <td className="py-1.5 px-2 text-slate-400">{n.line ?? '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <ReactFlow
          nodes={nodes}
          edges={edges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={onNodeClick}
          onNodeMouseEnter={onNodeMouseEnter}
          onNodeMouseLeave={onNodeMouseLeave}
          onPaneClick={() => {
            setFocusedNodeId(null);
            setSelectedRawNode(null);
          }}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.14 }}
          minZoom={0.2}
          maxZoom={2}
          proOptions={{ hideAttribution: true }}
        >
          <Background
            variant={BackgroundVariant.Dots}
            gap={18}
            size={1.6}
            color={whiteboard ? '#cbd5e1' : '#334155'}
          />
          <Controls
            className={
              whiteboard
                ? '!bg-white !border-slate-200 !text-slate-700 [&>button]:!bg-white [&>button]:!border-slate-200 [&>button:hover]:!bg-slate-100'
                : '!bg-[#12131b] !border-slate-800 !text-slate-200 [&>button]:!bg-[#12131b] [&>button]:!border-slate-800 [&>button:hover]:!bg-slate-800'
            }
          />
          <MiniMap
            pannable
            zoomable
            nodeColor={(n) => {
              if (n.type === 'columnHeader') return 'transparent';
              const role = (n.data as PillNodeData | undefined)?.role || 'statement';
              return ROLE_STYLES[role]?.minimap || '#64748b';
            }}
            maskColor={whiteboard ? 'rgba(241, 245, 249, 0.72)' : 'rgba(11, 12, 17, 0.78)'}
            className={
              whiteboard
                ? '!bg-white/95 !border !border-slate-200 !rounded-lg shadow-sm'
                : '!bg-[#12131b]/95 !border !border-slate-800 !rounded-lg'
            }
          />
        </ReactFlow>
      )}

      {/* Node Inspector Drawer */}
      {selectedRawNode && viewMode === 'graph' && (
        <div
          className={`absolute bottom-3 right-3 z-20 w-80 max-w-[calc(100%-24px)] rounded-xl border backdrop-blur-md p-3.5 shadow-2xl text-xs space-y-2 ${whiteboard
            ? 'border-violet-300 bg-white/95 text-slate-900'
            : 'border-violet-500/40 bg-[#12131c]/95 text-slate-100'
            }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-semibold">
              <RoleIcon role={resolveVisualRole(selectedRawNode)} className="w-4 h-4 text-violet-500" />
              <span>{selectedRawNode.name || selectedRawNode.label || 'Node Inspector'}</span>
            </div>
            <button
              type="button"
              onClick={() => {
                setSelectedRawNode(null);
                setFocusedNodeId(null);
              }}
              className={`p-1 rounded ${whiteboard
                ? 'hover:bg-slate-100 text-slate-500 hover:text-slate-900'
                : 'hover:bg-slate-800 text-slate-400 hover:text-slate-200'
                }`}
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-1 font-mono text-[11px]">
            <div className="flex items-center justify-between gap-2">
              <span className={whiteboard ? 'text-slate-500' : 'text-slate-400'}>Type</span>
              <Badge variant="outline" className="text-[10px]">
                {selectedRawNode.label || 'NODE'}
              </Badge>
            </div>
            {selectedRawNode.path && (
              <div className="flex items-center justify-between gap-2">
                <span className={whiteboard ? 'text-slate-500 shrink-0' : 'text-slate-400 shrink-0'}>
                  Location
                </span>
                <span className="truncate">
                  {selectedRawNode.path}
                  {selectedRawNode.line != null ? `:${selectedRawNode.line}` : ''}
                </span>
              </div>
            )}
            {(selectedRawNode.source_category || selectedRawNode.sink_category) && (
              <div className="flex items-center justify-between gap-2">
                <span className={whiteboard ? 'text-slate-500' : 'text-slate-400'}>Category</span>
                <span className={whiteboard ? 'text-amber-600 font-semibold' : 'text-amber-300'}>
                  {selectedRawNode.sink_category || selectedRawNode.source_category}
                </span>
              </div>
            )}
          </div>

          {(selectedRawNode.fullBlockCode || selectedRawNode.code) && (
            <pre
              className={`p-2 rounded-lg border text-[11px] font-mono overflow-x-auto whitespace-pre-wrap break-all max-h-40 ${whiteboard
                ? 'bg-slate-50 border-slate-200 text-slate-800'
                : 'bg-[#0b0c11] border-slate-800 text-slate-200'
                }`}
            >
              {selectedRawNode.fullBlockCode || selectedRawNode.code}
            </pre>
          )}
        </div>
      )}
    </div>
  );
};
