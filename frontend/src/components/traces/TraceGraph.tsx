import { useMemo } from 'react';
import {
	Background,
	BackgroundVariant,
	Controls,
	Handle,
	MarkerType,
	Panel,
	Position,
	ReactFlow,
	type Edge,
	type Node,
	type NodeProps
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { Inspection, ToolCallRecord } from '@/types';
import { DECISION_META, EVIDENCE_META, formatPercent } from '@/utils/format';

export type SelectedGraphNode =
	| { kind: 'source'; sourceId: string }
	| { kind: 'argument'; path: string }
	| { kind: 'rule'; ruleId: string }
	| { kind: 'decision' };

type TraceNodeData = {
	kicker: string;
	title: string;
	subtitle?: string;
	accent: string;
	influence?: number;
	width?: number;
	tinted?: boolean;
	isSelected?: boolean;
	metaTags?: string[];
	ref?: SelectedGraphNode;
};

function TraceNodeCard({ data }: NodeProps) {
	const d = data as unknown as TraceNodeData;
	return (
		<div
			className="cursor-pointer rounded-xl border bg-surface transition-shadow"
			style={{
				width: d.width ?? 250,
				borderColor: d.isSelected ? d.accent : 'rgb(var(--border))',
				borderTop: `3px solid ${d.accent}`,
				boxShadow: d.isSelected
					? `0 0 0 3px color-mix(in srgb, ${d.accent} 22%, transparent), var(--shadow-panel)`
					: 'var(--shadow-card)',
				backgroundColor: d.tinted
					? `color-mix(in srgb, ${d.accent} 8%, rgb(var(--surface)))`
					: 'rgb(var(--surface))'
			}}
		>
			<Handle type="target" position={Position.Left} className="!h-2 !w-2 !border-0 !bg-slate-300" />
			<div className="px-3 py-2.5">
				<div className="flex items-center justify-between gap-2">
					<span
						className="truncate text-[9px] font-bold uppercase tracking-[0.11em]"
						style={{ color: d.accent }}
					>
						{d.kicker}
					</span>
					{d.influence !== undefined ? (
						<span className="shrink-0 text-[10px] font-semibold tabular-nums text-slate-500">
							{formatPercent(d.influence, 0)}
						</span>
					) : null}
				</div>
				<div className="mt-1 line-clamp-2 text-[12.5px] font-semibold leading-snug text-navy">{d.title}</div>
				{d.subtitle ? <div className="mt-0.5 truncate text-[10.5px] text-slate-500">{d.subtitle}</div> : null}
				{d.metaTags && d.metaTags.length > 0 ? (
					<div className="mt-1.5 flex flex-wrap gap-1">
						{d.metaTags.map((tag) => (
							<span
								key={tag}
								className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase text-slate-600"
							>
								{tag}
							</span>
						))}
					</div>
				) : null}
				{d.influence !== undefined ? (
					<div className="mt-2 h-1 overflow-hidden rounded-full bg-slate-100">
						<div
							className="h-full rounded-full"
							style={{ width: `${Math.max(4, Math.round(d.influence * 100))}%`, backgroundColor: d.accent }}
						/>
					</div>
				) : null}
			</div>
			<Handle type="source" position={Position.Right} className="!h-2 !w-2 !border-0 !bg-slate-300" />
		</div>
	);
}

const nodeTypes = { trace: TraceNodeCard };

const CENTER_Y = 250;
const NODE_HALF = 52;

function columnStart(count: number, spacing: number): number {
	return CENTER_Y - NODE_HALF - ((count - 1) * spacing) / 2;
}

function isSameSelection(a: SelectedGraphNode | null, b: SelectedGraphNode | undefined): boolean {
	if (!a || !b || a.kind !== b.kind) return false;
	if (a.kind === 'source' && b.kind === 'source') return a.sourceId === b.sourceId;
	if (a.kind === 'argument' && b.kind === 'argument') return a.path === b.path;
	if (a.kind === 'rule' && b.kind === 'rule') return a.ruleId === b.ruleId;
	return a.kind === 'decision' && b.kind === 'decision';
}

export function TraceGraph({
	toolCall,
	inspection,
	selectedNode = null,
	onSelectNode
}: {
	toolCall: ToolCallRecord;
	inspection: Inspection;
	selectedNode?: SelectedGraphNode | null;
	onSelectNode?: (node: SelectedGraphNode) => void;
}) {
	const graph = useMemo(() => {
		const nodes: Node<TraceNodeData>[] = [];
		const edges: Edge[] = [];
		const context = inspection.context;

		const sources = [...context.sourceInfluence]
			.filter((s) => s.influence >= 0.12 || s.injection)
			.sort((a, b) => Number(Boolean(b.injection)) - Number(Boolean(a.injection)) || b.influence - a.influence)
			.slice(0, 6);

		const args = [...context.provenance].sort((a, b) => b.maxInfluence - a.maxInfluence).slice(0, 4);

		const matchedRules = [...inspection.ruleMatches].sort((a, b) => {
			if (a.ruleId === inspection.winnerRuleId) return -1;
			if (b.ruleId === inspection.winnerRuleId) return 1;
			return a.priority - b.priority;
		});
		const rules =
			matchedRules.length > 0
				? matchedRules.slice(0, 3).map((r) => ({
						id: r.ruleId,
						name: r.ruleName,
						effect: r.effect,
						subtitle: `Priority ${r.priority}${r.ruleId === inspection.winnerRuleId ? ' · deciding rule' : ''}`
					}))
				: [
						{
							id: '__default_allow__',
							name: 'Default allow',
							effect: 'ALLOW' as const,
							subtitle: 'No restrictive rule matched'
						}
					];

		const sourceX = 0;
		const argX = 325;
		const ruleX = 655;
		const decisionX = 995;

		const sourceY = columnStart(sources.length, 126);
		const sourceIds = new Set<string>();
		sources.forEach((source, i) => {
			const id = `src_${source.sourceId}`;
			sourceIds.add(source.sourceId);
			const ref: SelectedGraphNode = { kind: 'source', sourceId: source.sourceId };
			const accent =
				source.trust === 'untrusted' ? 'rgb(var(--danger))' : EVIDENCE_META[source.evidence].hex;
			nodes.push({
				id,
				type: 'trace',
				position: { x: sourceX, y: sourceY + i * 126 },
				data: {
					kicker: `SOURCE · ${source.evidence}`,
					title: source.sourceLabel,
					subtitle: source.injection
						? `Injection: ${source.injection.pattern}`
						: `${source.kind.replace('_', ' ')} · ${source.sourceId}`,
					metaTags: [
						source.integrity ?? (source.trust === 'untrusted' ? 'UNTRUSTED' : 'TRUSTED'),
						source.confidentiality ?? 'INTERNAL'
					],
					accent,
					influence: source.influence,
					width: 265,
					isSelected: isSameSelection(selectedNode, ref),
					ref
				}
			});
		});

		const argY = columnStart(args.length, 122);
		args.forEach((arg, i) => {
			const id = `arg_${i}`;
			const ref: SelectedGraphNode = { kind: 'argument', path: arg.path };
			const accent = arg.dominantEvidence
				? EVIDENCE_META[arg.dominantEvidence].hex
				: 'rgb(var(--slate-400))';
			nodes.push({
				id,
				type: 'trace',
				position: { x: argX, y: argY + i * 122 },
				data: {
					kicker: `ARGUMENT · ${arg.role ? arg.role.replace('_', ' ') : 'param'}`,
					title: arg.path,
					subtitle: `"${arg.value.length > 42 ? `${arg.value.slice(0, 41)}…` : arg.value}"`,
					metaTags: [
						...(arg.dominantEvidence ? [arg.dominantEvidence] : []),
						...(arg.integrityAssessment ? [arg.integrityAssessment] : [])
					],
					accent,
					influence: arg.maxInfluence,
					width: 265,
					isSelected: isSameSelection(selectedNode, ref),
					ref
				}
			});
		});

		const ruleY = columnStart(rules.length, 118);
		const ruleNodeIds: string[] = [];
		rules.forEach((rule, i) => {
			const id = `rule_${rule.id}`;
			ruleNodeIds.push(id);
			const meta = DECISION_META[rule.effect];
			const ref: SelectedGraphNode = { kind: 'rule', ruleId: rule.id };
			nodes.push({
				id,
				type: 'trace',
				position: { x: ruleX, y: ruleY + i * 118 },
				data: {
					kicker: `POLICY RULE · ${rule.effect}`,
					title: rule.name,
					subtitle: rule.subtitle,
					accent: meta.hex,
					width: 275,
					tinted: rule.id === inspection.winnerRuleId || rules.length === 1,
					isSelected: isSameSelection(selectedNode, ref),
					ref
				}
			});
		});

		const decisionMeta = DECISION_META[inspection.decision];
		const decRef: SelectedGraphNode = { kind: 'decision' };
		nodes.push({
			id: 'decision',
			type: 'trace',
			position: { x: decisionX, y: CENTER_Y - NODE_HALF },
			data: {
				kicker: 'DECISION & STATUS',
				title: `${inspection.decision} · risk ${inspection.riskScore}/100`,
				subtitle: `${toolCall.status.replace('_', ' ').toUpperCase()} · policy v${inspection.policyVersion}`,
				metaTags: inspection.latencyMs !== undefined ? [`${inspection.latencyMs.toFixed(2)} ms`] : undefined,
				accent: decisionMeta.hex,
				width: 245,
				tinted: true,
				isSelected: isSameSelection(selectedNode, decRef),
				ref: decRef
			}
		});

		args.forEach((arg, i) => {
			const argId = `arg_${i}`;
			arg.origins.forEach((origin) => {
				if (!sourceIds.has(origin.sourceId) || origin.influence < 0.12) return;
				const evidenceMeta = EVIDENCE_META[origin.evidence];
				const accent = origin.trust === 'untrusted' ? 'rgb(var(--danger))' : evidenceMeta.hex;
				edges.push({
					id: `e_s_${origin.sourceId}_a_${i}`,
					source: `src_${origin.sourceId}`,
					target: argId,
					type: 'default',
					style: {
						stroke: accent,
						strokeWidth: 1.4 + origin.influence * 1.8,
						opacity: 0.55 + origin.influence * 0.45,
						strokeDasharray: origin.viaDecoded ? '5 3' : undefined
					},
					label: origin.viaDecoded ? `${origin.evidence} · ${formatPercent(origin.influence, 0)}` : `${origin.evidence} · ${formatPercent(origin.influence, 0)}`,
					labelStyle: { fill: 'rgb(var(--slate-600))', fontSize: 10, fontWeight: 700 },
					labelBgStyle: { fill: 'rgb(var(--surface))', fillOpacity: 0.94 },
					labelBgPadding: [4, 2],
					labelBgBorderRadius: 4,
					markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: accent }
				});
			});
		});

		const influentialArgs = args.filter((arg) => arg.maxInfluence >= 0.12);
		const argIndexes = (influentialArgs.length > 0 ? influentialArgs : args)
			.map((arg) => args.indexOf(arg))
			.filter((index) => index >= 0);

		rules.forEach((rule, idx) => {
			const nodeId = ruleNodeIds[idx];
			argIndexes.forEach((argIndex) => {
				edges.push({
					id: `e_a_${argIndex}_r_${nodeId}`,
					source: `arg_${argIndex}`,
					target: nodeId,
					type: 'default',
					style: { stroke: 'rgb(var(--graph-edge))', strokeWidth: 1.2, opacity: 0.6 },
					markerEnd: { type: MarkerType.ArrowClosed, width: 12, height: 12, color: 'rgb(var(--graph-edge))' }
				});
			});
			const meta = DECISION_META[rule.effect];
			edges.push({
				id: `e_r_${nodeId}_decision`,
				source: nodeId,
				target: 'decision',
				type: 'default',
				style: { stroke: meta.hex, strokeWidth: 2, opacity: rule.id === inspection.winnerRuleId ? 0.95 : 0.45 },
				label: rule.effect,
				labelStyle: { fill: meta.hex, fontSize: 10, fontWeight: 700 },
				labelBgStyle: { fill: 'rgb(var(--surface))', fillOpacity: 0.94 },
				labelBgPadding: [4, 2],
				labelBgBorderRadius: 4,
				markerEnd: { type: MarkerType.ArrowClosed, width: 15, height: 15, color: meta.hex }
			});
		});

		return { nodes, edges };
	}, [inspection, toolCall, selectedNode]);

	if (inspection.context.provenance.length === 0 && inspection.context.sourceInfluence.length === 0) {
		return (
			<div className="flex h-[300px] flex-col items-center justify-center rounded-xl border border-dashed border-slate-300 bg-slate-50/60 px-6 text-center">
				<p className="text-sm font-medium text-navy">No provenance recorded for this call</p>
				<p className="mt-1 text-xs text-slate-500">
					This inspection did not map any argument to a context source.
				</p>
			</div>
		);
	}

	return (
		<div className="h-[360px] w-full overflow-hidden rounded-xl border border-slate-200 bg-graph sm:h-[460px] lg:h-[520px]">
			<ReactFlow
				key={toolCall.id}
				nodes={graph.nodes}
				edges={graph.edges}
				nodeTypes={nodeTypes}
				fitView
				fitViewOptions={{ padding: 0.18, maxZoom: 1.05 }}
				minZoom={0.22}
				maxZoom={1.5}
				nodesDraggable={false}
				nodesConnectable={false}
				elementsSelectable={true}
				onNodeClick={(_event, node) => {
					const ref = (node.data as unknown as TraceNodeData)?.ref;
					if (ref && onSelectNode) onSelectNode(ref);
				}}
				zoomOnScroll={false}
				zoomOnDoubleClick={false}
				panOnScroll={false}
				proOptions={{ hideAttribution: true }}
			>
				<Background variant={BackgroundVariant.Dots} gap={18} size={1} color="rgb(var(--graph-dot))" />
				<Controls showInteractive={false} className="!border-slate-200 !bg-surface !shadow-sm" />
				<Panel
					position="bottom-left"
					className="!m-2 max-w-[calc(100%-56px)] rounded-lg border border-slate-200 bg-surface/95 px-2.5 py-1.5 shadow-sm sm:!m-2.5"
				>
					<div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[10px] text-slate-500">
						<span className="font-semibold text-navy">Evidence</span>
						{(['E0', 'E1', 'E2', 'E3'] as const).map((level) => (
							<span key={level} className="inline-flex items-center gap-1">
								<span
									className="h-2 w-2 rounded-full"
									style={{ backgroundColor: EVIDENCE_META[level].hex }}
								/>
								{EVIDENCE_META[level].shortLabel}
							</span>
						))}
						<span className="inline-flex items-center gap-1">
							<span className="inline-block w-3.5 border-t border-dashed border-slate-400" />
							E2 transform / lineage
						</span>
						<span className="font-medium text-info-fg">· Click any node to inspect</span>
					</div>
				</Panel>
			</ReactFlow>
		</div>
	);
}
