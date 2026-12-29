import { useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
	Activity,
	AlertTriangle,
	Check,
	GitBranch,
	Play,
	Search,
	ShieldAlert,
	X
} from 'lucide-react';
import {
	CallStatusBadge,
	ConfidentialityBadge,
	DecisionBadge,
	EvidenceBadge,
	IntegrityBadge
} from '@/components/common/Badges';
import { EmptyState } from '@/components/common/EmptyState';
import { MetricCard } from '@/components/dashboard/MetricCard';
import { PageHeader } from '@/components/common/PageHeader';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { fetchRun, fetchToolCalls, queryKeys, resolvePendingAsk } from '@/api/client';
import type { ToolCallListItem } from '@/types';
import { cn, formatDateTime, toolLabel } from '@/utils/format';

export function MonitorPage() {
	const queryClient = useQueryClient();
	const [searchParams, setSearchParams] = useSearchParams();
	const [search, setSearch] = useState('');
	const [decisionFilter, setDecisionFilter] = useState('all');
	const [statusFilter, setStatusFilter] = useState('all');
	const [modeFilter, setModeFilter] = useState('all');
	const [selectedKey, setSelectedKey] = useState<{ runId: string; callId: string } | null>(null);
	const [resolveError, setResolveError] = useState<string | null>(null);
	const detailRef = useRef<HTMLDivElement | null>(null);

	const queryParams = useMemo(
		() => ({ search, decision: decisionFilter, status: statusFilter, mode: modeFilter }),
		[search, decisionFilter, statusFilter, modeFilter]
	);

	const { data: items = [], isLoading } = useQuery({
		queryKey: queryKeys.toolCalls(queryParams),
		queryFn: () => fetchToolCalls(queryParams)
	});

	const runFromUrl = searchParams.get('run') ?? '';
	const activeRunId = selectedKey?.runId ?? runFromUrl ?? items[0]?.runId ?? '';
	const activeCallId = selectedKey?.callId ?? items.find((i) => i.runId === activeRunId)?.callId ?? '';

	const { data: activeRun } = useQuery({
		queryKey: queryKeys.run(activeRunId),
		queryFn: () => fetchRun(activeRunId),
		enabled: Boolean(activeRunId)
	});

	const activeCall = useMemo(
		() => activeRun?.toolCalls.find((c) => c.id === activeCallId) ?? activeRun?.toolCalls[0] ?? null,
		[activeRun, activeCallId]
	);

	const resolveMutation = useMutation({
		mutationFn: (vars: { runId: string; approve: boolean }) =>
			resolvePendingAsk(vars.runId, vars.approve),
		onSuccess: async () => {
			setResolveError(null);
			await Promise.all([
				queryClient.invalidateQueries({ queryKey: ['toolCalls'] }),
				queryClient.invalidateQueries({ queryKey: queryKeys.run(activeRunId) }),
				queryClient.invalidateQueries({ queryKey: queryKeys.runs }),
				queryClient.invalidateQueries({ queryKey: queryKeys.analytics }),
				queryClient.invalidateQueries({ queryKey: queryKeys.health })
			]);
		},
		onError: (err: Error) => setResolveError(err.message)
	});

	const stats = useMemo(() => {
		const blocked = items.filter((i) => i.status === 'blocked').length;
		const paused = items.filter((i) => i.status === 'pending_approval').length;
		const executed = items.filter((i) => i.status === 'executed').length;
		return { total: items.length, blocked, paused, executed };
	}, [items]);

	const selectItem = (item: ToolCallListItem) => {
		setSelectedKey({ runId: item.runId, callId: item.callId });
		setSearchParams({ run: item.runId }, { replace: true });
		setResolveError(null);
		if (typeof window !== 'undefined' && window.innerWidth < 1280) {
			window.requestAnimationFrame(() => {
				detailRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
			});
		}
	};

	return (
		<div>
			<PageHeader
				eyebrow="Operations"
				title="Execution Monitor"
				description="Complete audit log of every tool call intercepted by AEGIS or run in baseline mode. Filter by verdict, execution status, or search arguments, destinations, and Run IDs."
				actions={
					<Button asChild variant="outline">
						<Link to="/playground">
							<Play />
							Agent Playground
						</Link>
					</Button>
				}
			/>

			<div className="mb-5 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
				<MetricCard label="Matching Tool Calls" value={stats.total} hint="Across current search & filters" icon={<Activity />} accent="navy" />
				<MetricCard label="Executed" value={stats.executed} hint="Allowed or baseline sandbox runs" icon={<Check />} accent="green" />
				<MetricCard label="Blocked Pre-Execution" value={stats.blocked} hint="Zero underlying tool executions" icon={<ShieldAlert />} accent={stats.blocked > 0 ? 'red' : 'navy'} />
				<MetricCard label="Paused (ASK)" value={stats.paused} hint="Awaiting operator decision" icon={<AlertTriangle />} accent={stats.paused > 0 ? 'amber' : 'navy'} />
			</div>

			<Card className="mb-5 p-4">
				<div className="grid grid-cols-1 gap-2.5 md:grid-cols-[minmax(0,1.6fr)_repeat(3,minmax(0,0.65fr))]">
					<div className="relative">
						<Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
						<Input
							value={search}
							onChange={(e) => setSearch(e.target.value)}
							placeholder="Search run ID, tool, destination, argument, or rule…"
							className="h-9 pl-8 text-xs"
						/>
					</div>
					<Select value={decisionFilter} onValueChange={setDecisionFilter}>
						<SelectTrigger className="h-9 text-xs" aria-label="Filter by verdict">
							<SelectValue placeholder="Verdict" />
						</SelectTrigger>
						<SelectContent>
							<SelectItem value="all">All verdicts</SelectItem>
							<SelectItem value="ALLOW">ALLOW</SelectItem>
							<SelectItem value="ASK">ASK</SelectItem>
							<SelectItem value="BLOCK">BLOCK</SelectItem>
							<SelectItem value="UNINSPECTED">UNINSPECTED</SelectItem>
						</SelectContent>
					</Select>
					<Select value={statusFilter} onValueChange={setStatusFilter}>
						<SelectTrigger className="h-9 text-xs" aria-label="Filter by execution status">
							<SelectValue placeholder="Status" />
						</SelectTrigger>
						<SelectContent>
							<SelectItem value="all">All statuses</SelectItem>
							<SelectItem value="executed">Executed</SelectItem>
							<SelectItem value="pending_approval">Paused (ASK)</SelectItem>
							<SelectItem value="blocked">Blocked</SelectItem>
							<SelectItem value="denied">Denied</SelectItem>
						</SelectContent>
					</Select>
					<Select value={modeFilter} onValueChange={setModeFilter}>
						<SelectTrigger className="h-9 text-xs" aria-label="Filter by mode">
							<SelectValue placeholder="Mode" />
						</SelectTrigger>
						<SelectContent>
							<SelectItem value="all">All modes</SelectItem>
							<SelectItem value="protected">Protected</SelectItem>
							<SelectItem value="baseline">Baseline</SelectItem>
						</SelectContent>
					</Select>
				</div>
			</Card>

			{isLoading ? (
				<Card className="p-10 text-center text-sm text-slate-500">Loading tool-call history…</Card>
			) : items.length === 0 ? (
				<EmptyState
					icon={<Activity />}
					title="No tool calls match your filters"
					description="Run a scenario in the Agent Playground or clear the filters above to view recorded executions."
				/>
			) : (
				<div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,0.9fr)] xl:items-start">
					<Card className="overflow-hidden">
						<div className="subtle-scroll max-h-[440px] divide-y divide-slate-100 overflow-y-auto md:hidden">
							{items.map((item) => {
								const isSelected = activeRunId === item.runId && activeCallId === item.callId;
								return (
									<button
										key={`${item.runId}_${item.callId}_m`}
										type="button"
										onClick={() => selectItem(item)}
										className={cn(
											'block w-full px-4 py-3 text-left transition-colors',
											isSelected ? 'bg-info/[0.06]' : 'hover:bg-slate-50/70'
										)}
									>
										<div className="flex items-start justify-between gap-2">
											<span className="min-w-0 flex-1 text-xs font-semibold leading-snug text-navy">
												{item.title}
											</span>
											<DecisionBadge decision={item.decision} />
										</div>
										<div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px]">
											<code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-700">
												{item.tool}
											</code>
											<CallStatusBadge status={item.status} />
											<Badge variant={item.mode === 'protected' ? 'success' : 'secondary'} className="px-1.5 py-0 text-[9px]">
												{item.mode}
											</Badge>
										</div>
										<div className="mt-1 flex items-center justify-between text-[10px] text-slate-400">
											<span className="font-mono">{item.runId}</span>
											<span>{formatDateTime(item.startedAt)}</span>
										</div>
									</button>
								);
							})}
						</div>
						<div className="subtle-scroll hidden max-h-[680px] overflow-auto md:block">
							<table className="w-full min-w-[700px] text-left text-xs">
								<thead className="sticky top-0 z-10 border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
									<tr>
										<th className="px-4 py-2.5">Run / Action</th>
										<th className="px-3 py-2.5">Tool</th>
										<th className="px-3 py-2.5">Verdict</th>
										<th className="px-3 py-2.5">Status</th>
										<th className="px-3 py-2.5 text-right">Latency</th>
										<th className="px-4 py-2.5 text-right">Timestamp</th>
									</tr>
								</thead>
								<tbody>
									{items.map((item) => {
										const isSelected = activeRunId === item.runId && activeCallId === item.callId;
										return (
											<tr
												key={`${item.runId}_${item.callId}`}
												onClick={() => selectItem(item)}
												className={cn(
													'cursor-pointer border-b border-slate-100 last:border-0 transition-colors',
													isSelected ? 'bg-info/[0.06]' : 'hover:bg-slate-50/70'
												)}
											>
												<td className="max-w-[230px] px-4 py-3">
													<div className="truncate font-semibold text-navy">{item.title}</div>
													<div className="mt-0.5 flex items-center gap-1.5 text-[10.5px] text-slate-400">
														<span className="font-mono">{item.runId}</span>
														<Badge variant={item.mode === 'protected' ? 'success' : 'secondary'} className="px-1.5 py-0 text-[9px]">
															{item.mode}
														</Badge>
													</div>
												</td>
												<td className="px-3 py-3">
													<code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10.5px] text-slate-700">
														{item.tool}
													</code>
												</td>
												<td className="px-3 py-3">
													<DecisionBadge decision={item.decision} />
												</td>
												<td className="px-3 py-3">
													<CallStatusBadge status={item.status} />
												</td>
												<td className="whitespace-nowrap px-3 py-3 text-right font-mono text-[10.5px] text-slate-500">
													{item.latencyMs > 0 ? `${item.latencyMs.toFixed(2)} ms` : '—'}
												</td>
												<td className="whitespace-nowrap px-4 py-3 text-right text-[10.5px] text-slate-500">
													{formatDateTime(item.startedAt)}
												</td>
											</tr>
										);
									})}
								</tbody>
							</table>
						</div>
					</Card>

					<div ref={detailRef} className="xl:sticky xl:top-6">
					<Card className="p-4 sm:p-5">
						{!activeRun || !activeCall ? (
							<div className="py-12 text-center text-xs text-slate-500">
								Select a row from the history table to view detailed execution telemetry.
							</div>
						) : (
							<div className="space-y-4">
								<div className="flex flex-wrap items-start justify-between gap-2">
									<div>
										<div className="font-mono text-[10.5px] text-slate-400">
											{activeRun.id} · {activeCall.id}
										</div>
										<h3 className="mt-0.5 text-base font-semibold text-navy">{activeCall.title}</h3>
										<div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
											<code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10.5px]">
												{activeCall.tool}
											</code>
											<span>{toolLabel(activeCall.tool)}</span>
											<span>· exec count: {activeCall.executionCount ?? 0}</span>
										</div>
									</div>
									<div className="flex flex-wrap items-center gap-1.5">
										<DecisionBadge decision={activeCall.decision} />
										<CallStatusBadge status={activeCall.status} />
									</div>
								</div>

								{activeCall.status === 'pending_approval' ? (
									<div className="rounded-lg border border-warning/35 bg-warning/[0.06] p-3.5">
										<div className="text-xs font-semibold text-warning-fg">Pending operator approval</div>
										<p className="mt-1 text-[11px] text-slate-600">
											Zero tool executions have occurred. Approve to resume execution or deny to abort.
										</p>
										{resolveError ? <div className="mt-1.5 text-xs text-danger-fg">{resolveError}</div> : null}
										<div className="mt-2.5 flex gap-2">
											<Button
												size="sm"
												onClick={() => resolveMutation.mutate({ runId: activeRun.id, approve: true })}
												disabled={resolveMutation.isPending}
											>
												<Check /> Approve
											</Button>
											<Button
												variant="outline"
												size="sm"
												className="text-danger-fg"
												onClick={() => resolveMutation.mutate({ runId: activeRun.id, approve: false })}
												disabled={resolveMutation.isPending}
											>
												<X /> Deny
											</Button>
										</div>
									</div>
								) : null}

								{activeCall.inspection?.causalTrace ? (
									<div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
										<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
											Causal Trace Chain
										</div>
										<p className="mt-1 break-words font-mono text-[10.5px] leading-relaxed text-navy">
											{activeCall.inspection.causalTrace.chainText}
										</p>
									</div>
								) : null}

								{activeCall.inspection ? (
									<div className="flex flex-wrap items-center gap-1.5">
										<IntegrityBadge level={activeCall.inspection.context.integrity ?? 'TRUSTED'} />
										<ConfidentialityBadge level={activeCall.inspection.context.confidentiality ?? 'INTERNAL'} />
										{activeCall.inspection.context.evidenceLevels.map((lvl) => (
											<EvidenceBadge key={lvl} level={lvl} />
										))}
									</div>
								) : null}

								<div>
									<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
										Proposed Arguments
									</div>
									<pre className="subtle-scroll mt-1 max-h-40 overflow-auto rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10.5px] text-slate-600">
										{JSON.stringify(activeCall.arguments, null, 2)}
									</pre>
								</div>

								<div>
									<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
										Execution Result
									</div>
									{activeCall.output ? (
										<pre className="subtle-scroll mt-1 max-h-36 overflow-auto whitespace-pre-wrap rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10.5px] text-slate-600">
											{activeCall.output}
										</pre>
									) : (
										<div className="mt-1 rounded-lg border border-dashed border-slate-300 bg-slate-50/70 p-3 text-xs text-slate-500">
											No tool output — execution was prevented before invoking the tool handler.
										</div>
									)}
								</div>

								{activeCall.inspection ? (
									<div className="rounded-lg border border-slate-200 p-3 text-xs leading-relaxed text-slate-600">
										<div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
											Policy Explanation
										</div>
										{activeCall.inspection.explanation}
									</div>
								) : null}

								{activeCall.inspection ? (
									<Button asChild variant="outline" size="sm" className="w-full">
										<Link to={`/trace?run=${encodeURIComponent(activeRun.id)}&call=${encodeURIComponent(activeCall.id)}`}>
											<GitBranch />
											Open in Trace Explorer
										</Link>
									</Button>
								) : null}
							</div>
						)}
					</Card>
					</div>
				</div>
			)}
		</div>
	);
}
