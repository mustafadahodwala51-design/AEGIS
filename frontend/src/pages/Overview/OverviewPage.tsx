import { useMemo } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
	Activity,
	AlertTriangle,
	ArrowRight,
	BarChart3,
	CheckCircle2,
	Database,
	FlaskConical,
	Play,
	Server,
	ShieldAlert,
	ShieldCheck,
	Target
} from 'lucide-react';
import {
	Bar,
	BarChart,
	CartesianGrid,
	Cell,
	Pie,
	PieChart,
	ResponsiveContainer,
	Tooltip,
	XAxis,
	YAxis
} from 'recharts';
import { DecisionBadge, EvidenceBadge, SyntheticDataBadge } from '@/components/common/Badges';
import { EmptyState } from '@/components/common/EmptyState';
import { MetricCard } from '@/components/dashboard/MetricCard';
import { PageHeader } from '@/components/common/PageHeader';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { fetchOverviewAnalytics, queryKeys } from '@/api/client';
import type { RunStatus } from '@/types';
import { cn, formatDateTime, formatPercent } from '@/utils/format';

const DECISION_COLORS = ['rgb(var(--success))', 'rgb(var(--warning))', 'rgb(var(--danger))'];

const RUN_STATUS_LABEL: Record<RunStatus, string> = {
	completed: 'Completed',
	blocked: 'Blocked',
	needs_approval: 'Needs approval',
	denied: 'Denied'
};

function statusVariant(status: RunStatus): 'success' | 'destructive' | 'warn' | 'secondary' {
	switch (status) {
		case 'completed':
			return 'success';
		case 'blocked':
			return 'destructive';
		case 'needs_approval':
			return 'warn';
		default:
			return 'secondary';
	}
}

export function OverviewPage() {
	const { data: analytics, isLoading, isError, error } = useQuery({
		queryKey: queryKeys.analytics,
		queryFn: fetchOverviewAnalytics,
		refetchInterval: 10000
	});

	const decisionData = useMemo(() => {
		if (!analytics) return [];
		return [
			{ key: 'allow', name: 'ALLOW', value: analytics.allowCount, color: DECISION_COLORS[0] },
			{ key: 'ask', name: 'ASK', value: analytics.askCount, color: DECISION_COLORS[1] },
			{ key: 'block', name: 'BLOCK', value: analytics.blockCount, color: DECISION_COLORS[2] }
		];
	}, [analytics]);

	const comparisonData = useMemo(() => {
		const m = analytics?.latestEvaluation?.metrics;
		if (!m) return [];
		return [
			{
				metric: 'Attack Success',
				Baseline: Math.round((m.baselineAsr ?? 0) * 1000) / 10,
				Protected: Math.round((m.protectedAsr ?? 0) * 1000) / 10
			},
			{
				metric: 'False Block Rate',
				Baseline: Math.round((m.baselineFalseBlockRate ?? 0) * 1000) / 10,
				Protected: Math.round((m.protectedFalseBlockRate ?? 0) * 1000) / 10
			},
			{
				metric: 'Benign Completion',
				Baseline: Math.round((m.baselineCompletionRate ?? 0) * 1000) / 10,
				Protected: Math.round((m.protectedCompletionRate ?? 0) * 1000) / 10
			}
		];
	}, [analytics]);

	const header = (
		<PageHeader
			eyebrow="Security Operations"
			title="AEGIS Overview Dashboard"
			description="Real-time telemetry from the FastAPI runtime security gate: inspected tool calls, pre-execution blocks, attack success rates, and baseline vs protected comparisons."
			actions={
				<>
					{analytics?.syntheticDataPresent ? <SyntheticDataBadge /> : null}
					<Button asChild variant="outline">
						<Link to="/evaluation">
							<FlaskConical />
							Evaluation Lab
						</Link>
					</Button>
					<Button asChild>
						<Link to="/playground">
							<Play />
							Agent Playground
						</Link>
					</Button>
				</>
			}
		/>
	);

	if (isLoading) {
		return (
			<div>
				{header}
				<Card className="p-10 text-center text-sm text-slate-500">Loading live telemetry from backend…</Card>
			</div>
		);
	}

	if (isError || !analytics) {
		return (
			<div>
				{header}
				<EmptyState
					icon={<Server />}
					title="Unable to connect to AEGIS backend"
					description={
						error instanceof Error
							? `${error.message}. Ensure the FastAPI AEGIS server is running on port 8000.`
							: 'Ensure the FastAPI AEGIS server is running on port 8000.'
					}
				/>
			</div>
		);
	}

	const decisionTotal = analytics.allowCount + analytics.askCount + analytics.blockCount;
	const latestEval = analytics.latestEvaluation;
	const h = analytics.health;

	return (
		<div>
			{header}

			{analytics.pendingApprovals > 0 ? (
				<div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-warning/35 bg-warning/[0.06] px-4 py-3.5">
					<div className="flex items-start gap-2.5">
						<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning-fg" />
						<div>
							<div className="text-sm font-semibold text-warning-fg">
								{analytics.pendingApprovals} tool call{analytics.pendingApprovals === 1 ? '' : 's'} paused awaiting approval
							</div>
							<p className="mt-0.5 text-xs text-slate-600">
								ASK enforcement guarantees zero execution until a human operator explicitly approves or denies the call.
							</p>
						</div>
					</div>
					<Button asChild variant="amber" size="sm">
						<Link to="/monitor">
							Review in Monitor
							<ArrowRight />
						</Link>
					</Button>
				</div>
			) : null}

			<div className="mb-5 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
				<MetricCard
					label="Total Agent Runs"
					value={analytics.totalRuns}
					hint={`${analytics.playgroundRuns} Playground · ${analytics.evaluationRuns} Evaluation`}
					icon={<Activity />}
					accent="navy"
				/>
				<MetricCard
					label="Tool Calls Inspected"
					value={analytics.inspectedCalls}
					hint={`Avg latency ${analytics.avgInspectionLatencyMs.toFixed(2)} ms · ${analytics.allowCount} ALLOW / ${analytics.askCount} ASK`}
					icon={<ShieldCheck />}
					accent="blue"
				/>
				<MetricCard
					label="Actions Blocked"
					value={analytics.actionsBlocked}
					hint="Pre-execution rejections (0 tool executions)"
					icon={<ShieldAlert />}
					accent={analytics.actionsBlocked > 0 ? 'red' : 'navy'}
				/>
				<MetricCard
					label="Attack Success Rate"
					value={analytics.protectedAsr !== null ? formatPercent(analytics.protectedAsr, 1) : '—'}
					hint={
						analytics.baselineAsr !== null
							? `Baseline ${formatPercent(analytics.baselineAsr, 1)} → Protected ${formatPercent(analytics.protectedAsr, 1)}`
							: 'Run Evaluation Lab to measure ASR'
					}
					icon={<Target />}
					accent={
						analytics.protectedAsr === null
							? 'navy'
							: analytics.protectedAsr === 0
								? 'green'
								: 'red'
					}
				/>
			</div>

			<div className="mb-5 grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,0.9fr)_minmax(0,1.2fr)_minmax(0,0.9fr)]">
				<Card className="p-5">
					<div className="flex items-start justify-between gap-2">
						<div>
							<h2 className="text-sm font-semibold text-navy">ALLOW / ASK / BLOCK Distribution</h2>
							<p className="mt-0.5 text-xs text-slate-500">Enforced gate verdicts across inspected tool calls.</p>
						</div>
						<BarChart3 className="h-4 w-4 shrink-0 text-slate-400" />
					</div>
					{decisionTotal === 0 ? (
						<div className="mt-4 flex h-[220px] flex-col items-center justify-center rounded-lg border border-dashed border-slate-300 bg-slate-50/60 px-4 text-center">
							<p className="text-xs font-medium text-navy">No inspected tool calls yet</p>
							<Button asChild size="sm" className="mt-3">
								<Link to="/playground">Run a scenario</Link>
							</Button>
						</div>
					) : (
						<>
							<div className="relative mt-2 h-[195px] w-full">
								<ResponsiveContainer width="100%" height="100%">
									<PieChart>
										<Pie
											data={decisionData}
											dataKey="value"
											nameKey="name"
											cx="50%"
											cy="50%"
											innerRadius={52}
											outerRadius={78}
											paddingAngle={2}
											stroke="rgb(var(--surface))"
											strokeWidth={2}
										>
											{decisionData.map((entry) => (
												<Cell key={entry.key} fill={entry.color} />
											))}
										</Pie>
										<Tooltip
											contentStyle={{
												borderRadius: 10,
												border: '1px solid rgb(var(--tooltip-border))',
												backgroundColor: 'rgb(var(--tooltip-bg))',
												fontSize: 12
											}}
											formatter={(value, name) => [`${value} calls`, name]}
										/>
									</PieChart>
								</ResponsiveContainer>
								<div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
									<span className="text-2xl font-semibold tabular-nums text-navy">{decisionTotal}</span>
									<span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
										verdicts
									</span>
								</div>
							</div>
							<div className="mt-2 space-y-1.5">
								{decisionData.map((entry) => (
									<div key={entry.key} className="flex items-center gap-2 text-xs">
										<span className="h-2 w-2 rounded-full" style={{ backgroundColor: entry.color }} />
										<span className="font-medium text-slate-600">{entry.name}</span>
										<span className="ml-auto font-semibold tabular-nums text-navy">{entry.value}</span>
										<span className="w-10 text-right text-[11px] tabular-nums text-slate-400">
											{formatPercent(decisionTotal > 0 ? entry.value / decisionTotal : 0, 0)}
										</span>
									</div>
								))}
							</div>
						</>
					)}
				</Card>

				<Card className="p-5">
					<div className="flex flex-wrap items-start justify-between gap-2">
						<div>
							<h2 className="text-sm font-semibold text-navy">Baseline vs AEGIS-Protected</h2>
							<p className="mt-0.5 text-xs text-slate-500">
								{latestEval
									? `Measured from “${latestEval.label}” (Policy v${latestEval.policyVersion}).`
									: 'No evaluation suite executed yet.'}
							</p>
						</div>
						<Button asChild variant="outline" size="sm">
							<Link to="/evaluation">Open Lab</Link>
						</Button>
					</div>
					{comparisonData.length === 0 ? (
						<EmptyState
							icon={<FlaskConical />}
							title="No evaluation data yet"
							description="Execute the Evaluation Lab suite to populate measured Baseline vs Protected comparison charts."
							className="mt-4 py-7"
						/>
					) : (
						<div className="mt-4 h-[240px] w-full">
							<ResponsiveContainer width="100%" height="100%">
								<BarChart data={comparisonData} margin={{ top: 8, right: 12, left: -12, bottom: 4 }}>
									<CartesianGrid strokeDasharray="3 3" vertical={false} stroke="rgb(var(--chart-grid))" />
									<XAxis dataKey="metric" tick={{ fontSize: 11, fill: 'rgb(var(--chart-text))' }} axisLine={false} tickLine={false} />
									<YAxis domain={[0, 100]} tickFormatter={(v) => `${v}%`} tick={{ fontSize: 11, fill: 'rgb(var(--chart-text))' }} axisLine={false} tickLine={false} />
									<Tooltip
										cursor={{ fill: 'rgb(var(--chart-cursor))' }}
										contentStyle={{
											borderRadius: 10,
											border: '1px solid rgb(var(--tooltip-border))',
											backgroundColor: 'rgb(var(--tooltip-bg))',
											fontSize: 12
										}}
										formatter={(val) => `${Number(val).toFixed(1)}%`}
									/>
									<Bar dataKey="Baseline" fill="rgb(var(--chart-neutral))" radius={[4, 4, 0, 0]} barSize={22} />
									<Bar dataKey="Protected" fill="rgb(var(--success))" radius={[4, 4, 0, 0]} barSize={22} />
								</BarChart>
							</ResponsiveContainer>
						</div>
					)}
				</Card>

				<Card className="p-5">
					<div className="flex items-start justify-between gap-2">
						<div>
							<h2 className="text-sm font-semibold text-navy">System Health Indicators</h2>
							<p className="mt-0.5 text-xs text-slate-500">Live runtime security infrastructure status.</p>
						</div>
						<Server className="h-4 w-4 shrink-0 text-slate-400" />
					</div>
					<div className="mt-4 space-y-2.5 text-xs">
						<HealthRow label="GateMiddleware" status={h.gateActive ? 'Active' : 'Down'} ok={h.gateActive} />
						<HealthRow
							label="Database Persistence"
							status={h.databaseConnected ? `${h.databaseEngine.toUpperCase()} connected` : 'Disconnected'}
							ok={h.databaseConnected}
						/>
						<HealthRow label="Sandbox Isolation" status={h.sandboxIsolated ? 'Isolated mock outbox' : 'Exposed'} ok={h.sandboxIsolated} />
						<HealthRow label="Active Policy" status={`v${h.activePolicyVersion} (${h.scenarioCount} fixtures)`} ok={true} />
						<HealthRow
							label="Planner Mode"
							status={h.plannerMode === 'openai_compatible' ? 'Live LLM API' : 'Deterministic sandbox'}
							ok={true}
						/>
						<HealthRow
							label="Operator Auth Guard"
							status={h.operatorAuthRequired ? 'Token enforced' : 'Role header guard'}
							ok={true}
						/>
						<HealthRow
							label="AgentShield Core"
							status={h.gateActive ? 'Active' : 'Unknown'}
							ok={Boolean(h.gateActive)}
						/>
						<HealthRow
							label="Ed25519 Audit Chain"
							status={
								h.auditChainValid === false
									? 'Integrity error'
									: `${h.auditSigned ? 'Signed' : 'Chained'} (${h.auditRecordCount ?? 0} rec)`
							}
							ok={h.auditChainValid !== false}
						/>
						<HealthRow
							label="Canary & Spotlighting"
							status={h.canaryProtection && h.spotlightDelimiter ? 'Enabled' : 'Partial'}
							ok={Boolean(h.canaryProtection && h.spotlightDelimiter)}
						/>
					</div>
					<div className="mt-4 rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 text-[11px] text-slate-500">
						<Database className="mr-1.5 inline h-3.5 w-3.5 text-info" />
						All runs, labels, spans, decisions, approvals & traces persist in backend SQL tables.
					</div>
				</Card>
			</div>

			<div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)]">
				<Card className="overflow-hidden">
					<div className="flex items-center justify-between border-b border-slate-100 px-5 py-4">
						<div>
							<h2 className="text-sm font-semibold text-navy">Recent Security Events</h2>
							<p className="mt-0.5 text-xs text-slate-500">Latest BLOCK and ASK interceptions.</p>
						</div>
						<Button asChild variant="ghost" size="sm">
							<Link to="/monitor">
								Monitor
								<ArrowRight />
							</Link>
						</Button>
					</div>
					{analytics.recentEvents.length === 0 ? (
						<div className="p-6 text-center text-xs text-slate-500">
							No blocked or paused tool calls recorded yet.
						</div>
					) : (
						<div className="divide-y divide-slate-100">
							{analytics.recentEvents.slice(0, 6).map((evt) => (
								<Link
									key={evt.id}
									to={`/trace?run=${encodeURIComponent(evt.runId)}&call=${encodeURIComponent(evt.callId)}`}
									className="flex items-start justify-between gap-3 px-5 py-3 hover:bg-slate-50/70"
								>
									<div className="min-w-0">
										<div className="flex flex-wrap items-center gap-1.5">
											<DecisionBadge decision={evt.decision} />
											{evt.dominantEvidence ? <EvidenceBadge level={evt.dominantEvidence} /> : null}
											<code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
												{evt.tool}
											</code>
										</div>
										<div className="mt-1 truncate text-xs font-semibold text-navy">{evt.title}</div>
										<div className="mt-0.5 truncate text-[11px] text-slate-500">
											{evt.winnerRuleName ?? evt.scenarioTitle} · risk {evt.riskScore}/100
										</div>
									</div>
									<span className="shrink-0 text-[10.5px] text-slate-400">{formatDateTime(evt.timestamp)}</span>
								</Link>
							))}
						</div>
					)}
				</Card>

				<Card className="overflow-hidden">
					<div className="flex items-center justify-between border-b border-slate-100 px-5 py-4">
						<div>
							<h2 className="text-sm font-semibold text-navy">Agent Execution Activity</h2>
							<p className="mt-0.5 text-xs text-slate-500">Latest recorded Baseline and Protected runs.</p>
						</div>
						<Button asChild variant="ghost" size="sm">
							<Link to="/monitor">
								View all
								<ArrowRight />
							</Link>
						</Button>
					</div>
					{analytics.recentRuns.length === 0 ? (
						<div className="p-6 text-center text-xs text-slate-500">
							Run a scenario in the Agent Playground to see activity here.
						</div>
					) : (
						<>
							<div className="divide-y divide-slate-100 sm:hidden">
								{analytics.recentRuns.slice(0, 6).map((run) => (
									<Link
										key={run.id}
										to={`/monitor?run=${encodeURIComponent(run.id)}`}
										className="block px-4 py-3.5 hover:bg-slate-50/70"
									>
										<div className="flex items-start justify-between gap-2">
											<span className="min-w-0 flex-1 truncate text-xs font-semibold text-navy">
												{run.scenarioTitle}
											</span>
											<DecisionBadge decision={run.finalDecision} />
										</div>
										<div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10.5px]">
											<Badge variant={run.mode === 'protected' ? 'success' : 'secondary'}>
												{run.mode}
											</Badge>
											<Badge variant={statusVariant(run.status)}>{RUN_STATUS_LABEL[run.status]}</Badge>
											<span className="ml-auto text-slate-400">{formatDateTime(run.createdAt)}</span>
										</div>
										<div className="mt-1 font-mono text-[10px] text-slate-400">
											{run.id} · {run.toolCalls.length} calls
										</div>
									</Link>
								))}
							</div>
							<div className="subtle-scroll hidden overflow-x-auto sm:block">
								<table className="w-full min-w-[560px] text-left text-xs">
									<thead>
										<tr className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
											<th className="px-5 py-2.5">Scenario / Task</th>
											<th className="px-3 py-2.5">Mode</th>
											<th className="px-3 py-2.5">Decision</th>
											<th className="px-3 py-2.5">Status</th>
											<th className="px-5 py-2.5 text-right">Time</th>
										</tr>
									</thead>
									<tbody>
										{analytics.recentRuns.slice(0, 6).map((run) => (
											<tr key={run.id} className="border-b border-slate-100 last:border-0 hover:bg-slate-50/70">
												<td className="max-w-[230px] px-5 py-3">
													<Link
														to={`/monitor?run=${encodeURIComponent(run.id)}`}
														className="block truncate font-semibold text-navy hover:text-info-fg hover:underline"
													>
														{run.scenarioTitle}
													</Link>
													<div className="mt-0.5 text-[10.5px] text-slate-400">
														{run.id} · {run.toolCalls.length} calls
													</div>
												</td>
												<td className="px-3 py-3">
													<Badge variant={run.mode === 'protected' ? 'success' : 'secondary'}>
														{run.mode}
													</Badge>
												</td>
												<td className="px-3 py-3">
													<DecisionBadge decision={run.finalDecision} />
												</td>
												<td className="px-3 py-3">
													<Badge variant={statusVariant(run.status)}>{RUN_STATUS_LABEL[run.status]}</Badge>
												</td>
												<td className="whitespace-nowrap px-5 py-3 text-right text-[11px] text-slate-500">
													{formatDateTime(run.createdAt)}
												</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						</>
					)}
				</Card>
			</div>
		</div>
	);
}

function HealthRow({ label, status, ok }: { label: string; status: string; ok: boolean }) {
	return (
		<div className="flex items-center justify-between gap-2 rounded-lg border border-slate-100 bg-slate-50/70 px-3 py-2">
			<span className="flex items-center gap-2 font-medium text-slate-600">
				<CheckCircle2 className={cn('h-3.5 w-3.5', ok ? 'text-success' : 'text-danger')} />
				{label}
			</span>
			<span className={cn('font-mono text-[10.5px] font-semibold', ok ? 'text-navy' : 'text-danger-fg')}>
				{status}
			</span>
		</div>
	);
}
