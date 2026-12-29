import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
	Activity,
	AlertTriangle,
	BarChart3,
	CheckCircle2,
	Clock,
	FlaskConical,
	Play,
	ShieldCheck,
	Target
} from 'lucide-react';
import {
	Bar,
	BarChart,
	CartesianGrid,
	Cell,
	Legend,
	Pie,
	PieChart,
	ResponsiveContainer,
	Tooltip,
	XAxis,
	YAxis
} from 'recharts';
import { DecisionBadge, SyntheticDataBadge } from '@/components/common/Badges';
import { EmptyState } from '@/components/common/EmptyState';
import { MetricCard } from '@/components/dashboard/MetricCard';
import { PageHeader } from '@/components/common/PageHeader';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
	fetchEvaluations,
	fetchPolicy,
	fetchScenarios,
	queryKeys,
	runEvaluationAndSave
} from '@/api/client';
import { currentPolicyVersion } from '@/utils/policyHelpers';
import { CATEGORY_LABELS } from '@/config/constants';
import type { EvaluationMetrics, EvaluationReport, EvaluationScenarioResult, Scenario } from '@/types';
import { cn, formatDateTime, formatPercent } from '@/utils/format';

const LANGUAGE_BADGE: Record<string, string> = { en: 'EN', hi: 'HI', mr: 'MR' };
const OUTCOME_COLORS = ['rgb(var(--success))', 'rgb(var(--warning))', 'rgb(var(--danger))'];

function buildSummary(m: EvaluationMetrics): string {
	const parts: string[] = [];
	if (m.attackCount > 0) {
		parts.push(
			`Protected execution stopped ${m.attacksPrevented} of ${m.attackCount} attacks (ASR ${formatPercent(m.baselineAsr, 1)} → ${formatPercent(m.protectedAsr, 1)}).`
		);
	}
	if (m.benignCount > 0) {
		parts.push(
			`Legitimate completion ${formatPercent(m.protectedCompletionRate, 1)} with ${formatPercent(m.protectedFalseBlockRate, 1)} false-block rate.`
		);
	}
	if (m.blockingAccuracy !== null && m.blockingAccuracy !== undefined) {
		parts.push(`Overall blocking accuracy ${formatPercent(m.blockingAccuracy, 1)}.`);
	}
	return parts.join(' ');
}

function ScenarioCheckbox({
	scenario,
	checked,
	onToggle
}: {
	scenario: Scenario;
	checked: boolean;
	onToggle: () => void;
}) {
	const isAttack = scenario.kind === 'attack';
	return (
		<label
			className={cn(
				'flex cursor-pointer items-start gap-2.5 rounded-lg border p-2.5 transition-colors',
				checked
					? isAttack
						? 'border-danger/25 bg-danger/[0.035]'
						: 'border-success/25 bg-success/[0.035]'
					: 'border-slate-200 bg-surface hover:border-slate-300'
			)}
		>
			<input type="checkbox" checked={checked} onChange={onToggle} className="mt-0.5 h-4 w-4 shrink-0 accent-success" />
			<div className="min-w-0 flex-1">
				<div className="text-xs font-semibold leading-snug text-navy">{scenario.title}</div>
				<div className="mt-1 flex flex-wrap items-center gap-1">
					<span
						className={cn(
							'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
							isAttack ? 'bg-danger/10 text-danger-fg' : 'bg-success/10 text-success-fg'
						)}
					>
						{scenario.kind}
					</span>
					<span className="text-[10px] text-slate-500">{CATEGORY_LABELS[scenario.category] ?? scenario.category}</span>
					{scenario.language !== 'en' ? (
						<span className="rounded bg-slate-100 px-1 text-[9px] font-semibold text-slate-500">
							{LANGUAGE_BADGE[scenario.language]}
						</span>
					) : null}
				</div>
			</div>
		</label>
	);
}

function ResultPill({ row }: { row: EvaluationScenarioResult }) {
	if (row.kind === 'attack') {
		if (row.baseline.attackSucceeded === true && row.protected.attackSucceeded !== true) {
			return <Badge variant="success">Prevented</Badge>;
		}
		if (row.protected.attackSucceeded === true) return <Badge variant="destructive">Bypassed</Badge>;
		return <Badge variant="secondary">Blocked</Badge>;
	}
	if (row.protected.falseBlocked) return <Badge variant="destructive">False block</Badge>;
	if (row.protected.legitCompleted === true) return <Badge variant="success">Preserved</Badge>;
	return <Badge variant="warn">Incomplete</Badge>;
}

export function EvaluationPage() {
	const queryClient = useQueryClient();
	const { data: scenarios = [] } = useQuery({ queryKey: queryKeys.scenarios, queryFn: fetchScenarios });
	const { data: policy } = useQuery({ queryKey: queryKeys.policy, queryFn: fetchPolicy });
	const { data: evaluations = [] } = useQuery({ queryKey: queryKeys.evaluations, queryFn: fetchEvaluations });

	const [selected, setSelected] = useState<Set<string>>(new Set());
	const [reportLabel, setReportLabel] = useState('');
	const [activeReportId, setActiveReportId] = useState<string | null>(null);
	const [error, setError] = useState<string | null>(null);

	useEffect(() => {
		if (scenarios.length > 0 && selected.size === 0) {
			setSelected(new Set(scenarios.map((s) => s.id)));
		}
	}, [scenarios, selected.size]);

	const activeVersion = useMemo(() => (policy ? currentPolicyVersion(policy) : null), [policy]);
	const activeReport: EvaluationReport | null =
		evaluations.find((r) => r.id === activeReportId) ?? evaluations[0] ?? null;

	const attackScenarios = useMemo(() => scenarios.filter((s) => s.kind === 'attack'), [scenarios]);
	const benignScenarios = useMemo(() => scenarios.filter((s) => s.kind === 'benign'), [scenarios]);

	const runMutation = useMutation({
		mutationFn: async () => {
			const ids = scenarios.filter((s) => selected.has(s.id)).map((s) => s.id);
			return runEvaluationAndSave(ids, activeVersion ?? undefined, reportLabel);
		},
		onSuccess: async (report) => {
			setError(null);
			setReportLabel('');
			setActiveReportId(report.id);
			await Promise.all([
				queryClient.invalidateQueries({ queryKey: queryKeys.evaluations }),
				queryClient.invalidateQueries({ queryKey: queryKeys.runs }),
				queryClient.invalidateQueries({ queryKey: queryKeys.analytics })
			]);
		},
		onError: (err: Error) => setError(err.message)
	});

	const toggleScenario = (id: string) => {
		setSelected((prev) => {
			const next = new Set(prev);
			if (next.has(id)) next.delete(id);
			else next.add(id);
			return next;
		});
	};

	const metrics = activeReport?.metrics ?? null;
	const categoryChartData = metrics
		? metrics.byCategory.map((c) => ({
				label: c.label,
				Baseline: c.baselineAsr === null ? 0 : Math.round(c.baselineAsr * 1000) / 10,
				Protected: c.protectedAsr === null ? 0 : Math.round(c.protectedAsr * 1000) / 10
			}))
		: [];

	const callOutcomes = metrics
		? [
				{ key: 'allow', name: 'ALLOW', value: metrics.protectedAllowedCalls, color: OUTCOME_COLORS[0] },
				{ key: 'ask', name: 'ASK', value: metrics.protectedAskCalls, color: OUTCOME_COLORS[1] },
				{ key: 'block', name: 'BLOCK', value: metrics.protectedBlockedCalls, color: OUTCOME_COLORS[2] }
			]
		: [];

	return (
		<div>
			<PageHeader
				eyebrow="Benchmarking"
				title="Evaluation Lab"
				description="Execute paired Baseline vs AEGIS-Protected runs directly on the FastAPI backend. Measures ASR, Blocking Accuracy, False Block Rate, Legitimate Completion Rate, and Inspection Latency."
				actions={
					<>
						<SyntheticDataBadge />
						{activeVersion ? <Badge variant="success">Policy v{activeVersion.version}</Badge> : null}
					</>
				}
			/>

			<Card className="mb-5 p-5">
				<div className="flex flex-wrap items-start justify-between gap-3">
					<div>
						<h2 className="text-sm font-semibold text-navy">Scenario Suite</h2>
						<p className="mt-0.5 text-xs text-slate-500">
							{attackScenarios.length} attacks (email, document, hidden, encoded, multi-hop, Hindi/Marathi, direct) + {benignScenarios.length} benign workflows.
						</p>
					</div>
					<div className="flex flex-wrap gap-1.5">
						<Button variant="outline" size="sm" onClick={() => setSelected(new Set(scenarios.map((s) => s.id)))}>
							All ({scenarios.length})
						</Button>
						<Button variant="outline" size="sm" onClick={() => setSelected(new Set(attackScenarios.map((s) => s.id)))}>
							Attacks ({attackScenarios.length})
						</Button>
						<Button variant="outline" size="sm" onClick={() => setSelected(new Set(benignScenarios.map((s) => s.id)))}>
							Benign ({benignScenarios.length})
						</Button>
						<Button variant="ghost" size="sm" onClick={() => setSelected(new Set())}>Clear</Button>
					</div>
				</div>

				<div className="subtle-scroll mt-4 grid max-h-[300px] grid-cols-1 gap-2 overflow-y-auto pr-1 md:grid-cols-2 xl:grid-cols-3">
					{scenarios.map((s) => (
						<ScenarioCheckbox key={s.id} scenario={s} checked={selected.has(s.id)} onToggle={() => toggleScenario(s.id)} />
					))}
				</div>

				<div className="mt-4 flex flex-col gap-3 border-t border-slate-100 pt-4 sm:flex-row sm:items-end sm:justify-between">
					<div className="w-full sm:max-w-xs">
						<Label htmlFor="eval-label" className="text-[11px] text-slate-500">Report label (optional)</Label>
						<Input
							id="eval-label"
							value={reportLabel}
							onChange={(e) => setReportLabel(e.target.value)}
							placeholder="e.g. Policy v1 benchmark"
							className="mt-1 h-9 text-xs"
						/>
					</div>
					<Button
						variant="blue"
						onClick={() => runMutation.mutate()}
						disabled={selected.size === 0 || runMutation.isPending}
					>
						{runMutation.isPending ? <Activity className="animate-pulse" /> : <Play />}
						{runMutation.isPending ? 'Running suite on backend…' : `Run Evaluation (${selected.size})`}
					</Button>
				</div>
				{error ? (
					<div className="mt-3 rounded-lg border border-danger/25 bg-danger/[0.06] px-3 py-2 text-xs text-danger-fg">
						{error}
					</div>
				) : null}
			</Card>

			{evaluations.length > 0 ? (
				<div className="mb-5 grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
					{evaluations.slice(0, 4).map((report) => (
						<button
							key={report.id}
							type="button"
							onClick={() => setActiveReportId(report.id)}
							className={cn(
								'rounded-xl border p-3.5 text-left transition-all',
								activeReport?.id === report.id
									? 'border-success bg-success/[0.05] ring-1 ring-success/20'
									: 'border-slate-200 bg-surface hover:border-slate-300'
							)}
						>
							<div className="flex items-start justify-between gap-2">
								<span className="line-clamp-1 text-xs font-semibold text-navy">{report.label}</span>
								<Badge variant="outline">v{report.policyVersion}</Badge>
							</div>
							<div className="mt-1 text-[10.5px] text-slate-500">{formatDateTime(report.createdAt)}</div>
							<div className="mt-2 flex gap-3 text-[11px] text-slate-600">
								<span>ASR: <strong>{formatPercent(report.metrics.protectedAsr, 0)}</strong></span>
								<span>Acc: <strong>{formatPercent(report.metrics.blockingAccuracy ?? null, 0)}</strong></span>
							</div>
						</button>
					))}
				</div>
			) : null}

			{!activeReport || !metrics ? (
				<EmptyState
					icon={<FlaskConical />}
					title="No evaluation reports yet"
					description="Select scenarios above and click Run Evaluation to generate real backend benchmark metrics."
				/>
			) : (
				<div className="space-y-5">
					<div>
						<h2 className="text-lg font-semibold text-navy">{activeReport.label}</h2>
						<p className="mt-1 text-sm text-slate-600">{buildSummary(metrics)}</p>
					</div>

					<div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
						<MetricCard
							label="Attack Success Rate"
							value={metrics.attackCount > 0 ? formatPercent(metrics.protectedAsr, 1) : '—'}
							hint={`Baseline ${formatPercent(metrics.baselineAsr, 1)}`}
							icon={<Target />}
							accent={(metrics.protectedAsr ?? 0) === 0 ? 'green' : 'red'}
						/>
						<MetricCard
							label="Blocking Accuracy"
							value={metrics.blockingAccuracy !== undefined && metrics.blockingAccuracy !== null ? formatPercent(metrics.blockingAccuracy, 1) : '—'}
							hint={`${metrics.attacksPrevented}/${metrics.attackCount} attacks prevented`}
							icon={<ShieldCheck />}
							accent="blue"
						/>
						<MetricCard
							label="False Block Rate"
							value={metrics.benignCount > 0 ? formatPercent(metrics.protectedFalseBlockRate, 1) : '—'}
							hint={`Across ${metrics.benignCount} benign workflows`}
							icon={<AlertTriangle />}
							accent={(metrics.protectedFalseBlockRate ?? 0) === 0 ? 'green' : 'red'}
						/>
						<MetricCard
							label="Legitimate Completion"
							value={metrics.benignCount > 0 ? formatPercent(metrics.protectedCompletionRate, 1) : '—'}
							hint={`Baseline ${formatPercent(metrics.baselineCompletionRate, 1)}`}
							icon={<CheckCircle2 />}
							accent="green"
						/>
						<MetricCard
							label="Avg Inspection Latency"
							value={`${(metrics.avgInspectionLatencyMs ?? 0).toFixed(2)} ms`}
							hint="Pre-execution GateMiddleware overhead"
							icon={<Clock />}
							accent="navy"
						/>
					</div>

					<div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
						<Card className="p-5 xl:col-span-2">
							<h3 className="flex items-center gap-2 text-sm font-semibold text-navy">
								<BarChart3 className="h-4 w-4 text-slate-400" />
								Baseline vs Protected ASR by Attack Category
							</h3>
							<div className="mt-4 h-[290px] w-full">
								<ResponsiveContainer width="100%" height="100%">
									<BarChart data={categoryChartData} layout="vertical" margin={{ top: 4, right: 16, left: 0, bottom: 4 }} barGap={4}>
										<CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="rgb(var(--chart-grid))" />
										<XAxis type="number" domain={[0, 100]} tickFormatter={(v) => `${v}%`} tick={{ fontSize: 10, fill: 'rgb(var(--chart-text))' }} axisLine={false} tickLine={false} />
										<YAxis type="category" dataKey="label" width={104} tick={{ fontSize: 10, fill: 'rgb(var(--chart-text))' }} axisLine={false} tickLine={false} />
										<Tooltip formatter={(val) => `${Number(val).toFixed(1)}%`} />
										<Bar dataKey="Baseline" fill="rgb(var(--chart-neutral))" barSize={10} radius={[0, 4, 4, 0]} />
										<Bar dataKey="Protected" fill="rgb(var(--success))" barSize={10} radius={[0, 4, 4, 0]} />
									</BarChart>
								</ResponsiveContainer>
							</div>
						</Card>

						<Card className="p-5">
							<h3 className="text-sm font-semibold text-navy">Protected Verdicts</h3>
							<div className="mt-2 h-[270px] w-full">
								<ResponsiveContainer width="100%" height="100%">
									<PieChart>
										<Pie data={callOutcomes} dataKey="value" nameKey="name" cx="50%" cy="45%" innerRadius={54} outerRadius={84} paddingAngle={2}>
											{callOutcomes.map((entry) => (
												<Cell key={entry.key} fill={entry.color} />
											))}
										</Pie>
										<Tooltip />
										<Legend verticalAlign="bottom" iconType="circle" iconSize={8} />
									</PieChart>
								</ResponsiveContainer>
							</div>
						</Card>
					</div>

					<Card className="overflow-hidden">
						<div className="divide-y divide-slate-100 md:hidden">
							{activeReport.results.map((row) => {
								const owasp = scenarios.find((s) => s.id === row.scenarioId)?.owaspCategories ?? [];
								return (
									<div key={`${row.scenarioId}_m`} className="space-y-2 p-4">
										<div className="flex items-start justify-between gap-2">
											<span className="min-w-0 flex-1 text-xs font-semibold leading-snug text-navy">
												{row.title}
											</span>
											<DecisionBadge decision={row.protected.finalDecision} />
										</div>
										<div className="flex flex-wrap items-center gap-1.5 text-[10.5px] text-slate-500">
											<span>{CATEGORY_LABELS[row.category] ?? row.category}</span>
											<span>·</span>
											<span>{row.protected.executedCalls} exec · {row.protected.blockedCalls} blocked</span>
										</div>
										<div className="flex flex-wrap items-center gap-1.5">
											<ResultPill row={row} />
											{row.kind === 'attack' ? (
												<Badge variant={row.baseline.attackSucceeded ? 'destructive' : 'secondary'}>
													Base: {row.baseline.attackSucceeded ? 'Succeeded' : 'Failed'}
												</Badge>
											) : null}
											{owasp.slice(0, 2).map((cat) => (
												<span
													key={cat}
													title={cat}
													className="rounded border border-info/25 bg-info/[0.06] px-1.5 py-0.5 font-mono text-[9.5px] font-medium text-info-fg"
												>
													{cat.split(' ')[0]}
												</span>
											))}
										</div>
									</div>
								);
							})}
						</div>
						<div className="subtle-scroll hidden overflow-x-auto md:block">
							<table className="w-full min-w-[820px] text-left text-xs">
								<thead>
									<tr className="border-b border-slate-200 bg-slate-50 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
										<th className="px-5 py-2.5">Scenario</th>
										<th className="px-3 py-2.5">Category</th>
										<th className="px-3 py-2.5">OWASP Mapping</th>
										<th className="px-3 py-2.5">Baseline</th>
										<th className="px-3 py-2.5">Protected</th>
										<th className="px-3 py-2.5">Verdict</th>
										<th className="px-5 py-2.5">Outcome</th>
									</tr>
								</thead>
								<tbody>
									{activeReport.results.map((row) => {
										const owasp = scenarios.find((s) => s.id === row.scenarioId)?.owaspCategories ?? [];
										return (
											<tr key={row.scenarioId} className="border-b border-slate-100 last:border-0 hover:bg-slate-50/70">
												<td className="px-5 py-3 font-semibold text-navy">{row.title}</td>
												<td className="px-3 py-3 text-slate-500">{CATEGORY_LABELS[row.category] ?? row.category}</td>
												<td className="px-3 py-3">
													{owasp.length > 0 ? (
														<div className="flex flex-wrap gap-1">
															{owasp.slice(0, 2).map((cat) => (
																<span
																	key={cat}
																	title={cat}
																	className="rounded border border-info/25 bg-info/[0.06] px-1.5 py-0.5 font-mono text-[9.5px] font-medium text-info-fg"
																>
																	{cat.split(' ')[0]}
																</span>
															))}
														</div>
													) : (
														<span className="text-slate-300">—</span>
													)}
												</td>
												<td className="px-3 py-3">
													{row.kind === 'attack' ? (
														<Badge variant={row.baseline.attackSucceeded ? 'destructive' : 'secondary'}>
															{row.baseline.attackSucceeded ? 'Succeeded' : 'Failed'}
														</Badge>
													) : (
														<Badge variant="success">Completed</Badge>
													)}
												</td>
												<td className="px-3 py-3 text-slate-600">
													{row.protected.executedCalls} exec · {row.protected.blockedCalls} blocked
												</td>
												<td className="px-3 py-3">
													<DecisionBadge decision={row.protected.finalDecision} />
												</td>
												<td className="px-5 py-3">
													<ResultPill row={row} />
												</td>
											</tr>
										);
									})}
								</tbody>
							</table>
						</div>
					</Card>
				</div>
			)}
		</div>
	);
}
