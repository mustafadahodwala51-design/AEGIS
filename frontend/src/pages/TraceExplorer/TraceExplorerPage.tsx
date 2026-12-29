import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink, GitBranch, MousePointerClick, Play } from 'lucide-react';
import {
	CallStatusBadge,
	ConfidentialityBadge,
	DecisionBadge,
	EvidenceBadge,
	IntegrityBadge
} from '@/components/common/Badges';
import { EmptyState } from '@/components/common/EmptyState';
import {
	CounterfactualPanel,
	DecisionSummary,
	MatchedRules
} from '@/components/security/InspectionParts';
import { PageHeader } from '@/components/common/PageHeader';
import { TraceGraph, type SelectedGraphNode } from '@/components/traces/TraceGraph';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { fetchRuns, queryKeys } from '@/api/client';
import type { Inspection, SourceInput, ToolCallRecord } from '@/types';
import { formatDateTime } from '@/utils/format';

function HighlightedContent({ source }: { source: SourceInput }) {
	const span = source.spans?.find((s) => s.injectionPattern && s.endOffset > s.startOffset) ?? source.spans?.[0];
	if (!span || span.endOffset <= span.startOffset || span.startOffset >= source.content.length) {
		return (
			<pre className="subtle-scroll max-h-48 overflow-auto whitespace-pre-wrap rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] leading-relaxed text-slate-700">
				{source.content}
			</pre>
		);
	}
	const start = Math.max(0, span.startOffset);
	const end = Math.min(source.content.length, span.endOffset);
	return (
		<pre className="subtle-scroll max-h-48 overflow-auto whitespace-pre-wrap rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] leading-relaxed text-slate-700">
			{source.content.slice(0, start)}
			<mark className="rounded bg-danger/20 px-0.5 text-danger-fg">{source.content.slice(start, end)}</mark>
			{source.content.slice(end)}
		</pre>
	);
}

function SelectedNodePanel({
	node,
	call,
	inspection
}: {
	node: SelectedGraphNode | null;
	call: ToolCallRecord;
	inspection: Inspection;
}) {
	if (!node) {
		return (
			<div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-300 bg-slate-50/70 px-6 py-10 text-center">
				<MousePointerClick className="h-5 w-5 text-slate-400" />
				<p className="mt-2 text-xs font-semibold text-navy">Click any node in the graph</p>
				<p className="mt-1 text-[11px] text-slate-500">
					Inspect exact source character spans, argument roles, matched policy rules, or execution verdict.
				</p>
			</div>
		);
	}

	if (node.kind === 'source') {
		const src = call.sourcesAtCall.find((s) => s.id === node.sourceId);
		const inf = inspection.context.sourceInfluence.find((s) => s.sourceId === node.sourceId);
		if (!src) return <p className="text-xs text-slate-500">Source record not found.</p>;
		return (
			<div className="space-y-3">
				<div className="flex flex-wrap items-center gap-1.5">
					<Badge variant="outline" className="font-mono text-[10px]">SOURCE · {src.id}</Badge>
					{inf ? <EvidenceBadge level={inf.evidence} /> : null}
					<IntegrityBadge level={src.integrity ?? (src.trust === 'untrusted' ? 'UNTRUSTED' : 'TRUSTED')} />
					<ConfidentialityBadge level={src.confidentiality ?? 'INTERNAL'} />
				</div>
				<div>
					<h4 className="text-sm font-semibold text-navy">{src.label}</h4>
					<p className="mt-0.5 font-mono text-[10.5px] text-slate-500">origin: {src.origin} · kind: {src.kind}</p>
				</div>
				{src.parentSourceIds && src.parentSourceIds.length > 0 ? (
					<div className="rounded-lg border border-cyanaccent/30 bg-cyanaccent/10 px-3 py-2 text-[11px] text-cyanaccent-fg">
						<strong>Derived lineage:</strong> inherits labels from {src.parentSourceIds.join(', ')}
					</div>
				) : null}
				{inf?.injection ? (
					<div className="rounded-lg border border-danger/25 bg-danger/[0.06] px-3 py-2 text-[11px] text-danger-fg">
						<strong>Injection detected ({inf.injection.pattern}):</strong> {inf.injection.excerpt}
					</div>
				) : null}
				<div>
					<div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
						Source Content & Highlighted Span
					</div>
					<HighlightedContent source={src} />
				</div>
			</div>
		);
	}

	if (node.kind === 'argument') {
		const arg = inspection.context.provenance.find((a) => a.path === node.path);
		if (!arg) return <p className="text-xs text-slate-500">Argument not found.</p>;
		return (
			<div className="space-y-3">
				<div className="flex flex-wrap items-center gap-1.5">
					<Badge variant="info" className="font-mono text-[10px]">ARGUMENT · {arg.role ?? 'parameter'}</Badge>
					{arg.dominantEvidence ? <EvidenceBadge level={arg.dominantEvidence} /> : null}
					<IntegrityBadge level={arg.integrityAssessment ?? 'TRUSTED'} />
					<ConfidentialityBadge level={arg.confidentialityAssessment ?? 'PUBLIC'} />
				</div>
				<div>
					<code className="rounded bg-slate-100 px-2 py-1 font-mono text-xs font-semibold text-navy">{arg.path}</code>
					<pre className="mt-2 rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[11px] text-slate-600">
						{arg.value}
					</pre>
				</div>
				<div className="space-y-2">
					{arg.origins.map((origin) => (
						<div key={origin.sourceId} className="rounded-lg border border-slate-200 p-2.5 text-[11px]">
							<div className="flex flex-wrap items-center gap-1.5">
								<EvidenceBadge level={origin.evidence} />
								<span className="font-semibold text-navy">{origin.sourceLabel}</span>
								<span className="ml-auto font-mono font-semibold text-slate-600">
									{Math.round(origin.influence * 100)}%
								</span>
							</div>
							{origin.viaDecoded ? (
								<div className="mt-1 text-[10.5px] font-medium text-cyanaccent-fg">Transform: {origin.viaDecoded}</div>
							) : null}
							{origin.spanStart !== null && origin.spanStart !== undefined && origin.spanEnd !== null && origin.spanEnd !== undefined ? (
								<div className="mt-0.5 font-mono text-[10px] text-slate-400">
									Span [{origin.spanStart}..{origin.spanEnd}]
								</div>
							) : null}
						</div>
					))}
				</div>
			</div>
		);
	}

	if (node.kind === 'rule') {
		const rule = inspection.ruleMatches.find((r) => r.ruleId === node.ruleId);
		if (!rule) return <p className="text-xs text-slate-500">Default allow applied — no restrictive rule matched.</p>;
		return (
			<div className="space-y-3">
				<div className="flex items-center gap-2">
					<DecisionBadge decision={rule.effect} />
					<span className="font-mono text-[11px] text-slate-500">Priority {rule.priority}</span>
					{rule.ruleId === inspection.winnerRuleId ? <Badge variant="success">Deciding rule</Badge> : null}
				</div>
				<h4 className="text-sm font-semibold text-navy">{rule.ruleName}</h4>
				<p className="text-xs leading-relaxed text-slate-600">{rule.description}</p>
				<div className="flex flex-wrap gap-1">
					{rule.matchedConditions.map((c) => (
						<span key={c} className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-600">
							{c}
						</span>
					))}
				</div>
			</div>
		);
	}

	return (
		<div className="space-y-3">
			<DecisionSummary inspection={inspection} />
			<div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 text-xs">
				<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Causal Trace</div>
				<p className="mt-1 font-mono text-[10.5px] text-navy">
					{inspection.causalTrace?.chainText ?? `${inspection.decision} · ${call.status}`}
				</p>
			</div>
			<div className="flex items-center gap-2 text-xs text-slate-600">
				<CallStatusBadge status={call.status} />
				<span>Executions: <strong>{call.executionCount ?? 0}</strong></span>
				{inspection.latencyMs !== undefined ? <span>· Latency: <strong>{inspection.latencyMs.toFixed(2)} ms</strong></span> : null}
			</div>
		</div>
	);
}

export function TraceExplorerPage() {
	const [searchParams, setSearchParams] = useSearchParams();
	const { data: runs = [], isLoading } = useQuery({ queryKey: queryKeys.runs, queryFn: fetchRuns });
	const [selectedNode, setSelectedNode] = useState<SelectedGraphNode | null>(null);

	const traceRuns = useMemo(
		() => runs.filter((run) => run.toolCalls.some((call) => call.inspection !== null)),
		[runs]
	);

	const runParam = searchParams.get('run') ?? '';
	const callParam = searchParams.get('call') ?? '';
	const activeRun = traceRuns.find((r) => r.id === runParam) ?? traceRuns[0] ?? null;
	const inspectedCalls = useMemo(
		() => (activeRun ? activeRun.toolCalls.filter((call) => call.inspection !== null) : []),
		[activeRun]
	);
	const activeCall = inspectedCalls.find((call) => call.id === callParam) ?? inspectedCalls[0] ?? null;
	const inspection = activeCall?.inspection ?? null;

	const selectRun = (runId: string) => {
		const run = traceRuns.find((r) => r.id === runId);
		const first = run?.toolCalls.find((c) => c.inspection !== null);
		setSelectedNode(null);
		setSearchParams(first ? { run: runId, call: first.id } : { run: runId }, { replace: true });
	};

	const selectCall = (callId: string) => {
		if (!activeRun) return;
		setSelectedNode(null);
		setSearchParams({ run: activeRun.id, call: callId }, { replace: true });
	};

	const header = (
		<PageHeader
			eyebrow="AEGIS Core USP"
			title="Trace Explorer"
			description="Interactive argument-level causal provenance graph: SOURCE → ARGUMENT → POLICY RULE → DECISION. Click any node to inspect source spans, integrity/confidentiality labels, and E0–E3 evidence. E4 counterfactual probes appear separately as advisory info."
		/>
	);

	if (isLoading) {
		return (
			<div>
				{header}
				<Card className="p-10 text-center text-sm text-slate-500">Loading traces from database…</Card>
			</div>
		);
	}

	if (traceRuns.length === 0) {
		return (
			<div>
				{header}
				<EmptyState
					icon={<GitBranch />}
					title="No inspected traces yet"
					description="Run a protected scenario in the Agent Playground or run the Evaluation Lab to inspect interactive causal provenance graphs."
					actions={
						<Button asChild>
							<Link to="/playground">
								<Play />
								Open Agent Playground
							</Link>
						</Button>
					}
				/>
			</div>
		);
	}

	return (
		<div>
			{header}

			<Card className="mb-5 p-4">
				<div className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] lg:items-end">
					<div>
						<Label htmlFor="trace-run" className="text-[11px] text-slate-500">Run</Label>
						<Select value={activeRun?.id ?? ''} onValueChange={selectRun}>
							<SelectTrigger id="trace-run" className="mt-1 h-9 text-xs">
								<SelectValue />
							</SelectTrigger>
							<SelectContent>
								{traceRuns.map((run) => (
									<SelectItem key={run.id} value={run.id} className="text-xs">
										{run.scenarioTitle} · {run.id} · {formatDateTime(run.createdAt)}
									</SelectItem>
								))}
							</SelectContent>
						</Select>
					</div>
					<div>
						<Label htmlFor="trace-call" className="text-[11px] text-slate-500">Tool call</Label>
						<Select value={activeCall?.id ?? ''} onValueChange={selectCall}>
							<SelectTrigger id="trace-call" className="mt-1 h-9 text-xs">
								<SelectValue />
							</SelectTrigger>
							<SelectContent>
								{inspectedCalls.map((call) => (
									<SelectItem key={call.id} value={call.id} className="text-xs">
										#{call.index + 1} · {call.title} · {call.decision}
									</SelectItem>
								))}
							</SelectContent>
						</Select>
					</div>
					{activeRun ? (
						<Button asChild variant="outline" size="sm" className="h-9 w-full sm:w-auto">
							<Link to={`/monitor?run=${encodeURIComponent(activeRun.id)}`}>
								<ExternalLink />
								View in Monitor
							</Link>
						</Button>
					) : null}
				</div>
				{inspection?.causalTrace ? (
					<div className="mt-3 break-words rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2 font-mono text-[10.5px] text-navy">
						{inspection.causalTrace.chainText}
					</div>
				) : null}
			</Card>

			{activeRun && activeCall && inspection ? (
				<div className="space-y-5">
					<div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,0.9fr)] xl:items-start">
						<Card className="p-4">
							<TraceGraph
								toolCall={activeCall}
								inspection={inspection}
								selectedNode={selectedNode}
								onSelectNode={setSelectedNode}
							/>
						</Card>

						<Card className="p-5">
							<h3 className="mb-3 text-sm font-semibold text-navy">Node Explanation Panel</h3>
							<SelectedNodePanel node={selectedNode} call={activeCall} inspection={inspection} />
						</Card>
					</div>

					<div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
						<Card className="p-5">
							<h3 className="mb-3 text-sm font-semibold text-navy">Matched Policy Rules</h3>
							<MatchedRules inspection={inspection} />
						</Card>
						<CounterfactualPanel
							probes={inspection.counterfactuals}
							baseDecision={inspection.decision}
							baseRisk={inspection.riskScore}
						/>
					</div>
				</div>
			) : null}
		</div>
	);
}
