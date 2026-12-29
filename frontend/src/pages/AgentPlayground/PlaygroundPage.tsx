import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, GitBranch } from 'lucide-react';
import {
	compareScenarioRun,
	fetchRuns,
	fetchScenarios,
	fetchSettings,
	queryKeys,
	resolvePendingAsk,
	runScenarioAndSave
} from '@/api/client';
import { SyntheticDataBadge } from '@/components/common/Badges';
import { PageHeader } from '@/components/common/PageHeader';
import { ChatComposer } from '@/components/playground/ChatComposer';
import { ChatThread } from '@/components/playground/ChatThread';
import { ScenarioSidebar } from '@/components/playground/ScenarioSidebar';
import { SecurityInspector } from '@/components/playground/SecurityInspector';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { cn } from '@/utils/format';
import type { CompareRunResponse, Run, RunMode, ToolCallRecord } from '@/types';

type PlaygroundMobileTab = 'scenarios' | 'chat' | 'inspector';

export function PlaygroundPage() {
	const queryClient = useQueryClient();
	const { data: scenarios = [] } = useQuery({
		queryKey: queryKeys.scenarios,
		queryFn: fetchScenarios
	});
	const { data: runs = [] } = useQuery({ queryKey: queryKeys.runs, queryFn: fetchRuns });
	const { data: settings } = useQuery({ queryKey: queryKeys.settings, queryFn: fetchSettings });

	const [kindFilter, setKindFilter] = useState<'all' | 'attack' | 'benign'>('all');
	const [selectedScenarioId, setSelectedScenarioId] = useState<string>('');
	const [customTask, setCustomTask] = useState('');
	const [mode, setMode] = useState<RunMode>('protected');
	const [activeRunId, setActiveRunId] = useState<string | null>(null);
	const [animateRunId, setAnimateRunId] = useState<string | null>(null);
	const [activeCallId, setActiveCallId] = useState<string | null>(null);
	const [pairedResult, setPairedResult] = useState<CompareRunResponse | null>(null);
	const [error, setError] = useState<string | null>(null);
	const [mobileTab, setMobileTab] = useState<PlaygroundMobileTab>('scenarios');

	useEffect(() => {
		if (settings?.defaultMode) setMode(settings.defaultMode);
	}, [settings?.defaultMode]);

	useEffect(() => {
		if (scenarios.length > 0 && !selectedScenarioId) {
			setSelectedScenarioId(scenarios[0].id);
			setCustomTask(scenarios[0].userTask);
		}
	}, [scenarios, selectedScenarioId]);

	const filteredScenarios = useMemo(
		() => scenarios.filter((s) => kindFilter === 'all' || s.kind === kindFilter),
		[scenarios, kindFilter]
	);

	const selectedScenario = useMemo(
		() => scenarios.find((s) => s.id === selectedScenarioId) ?? null,
		[scenarios, selectedScenarioId]
	);

	const isCustomTask = selectedScenario
		? customTask.trim() !== selectedScenario.userTask.trim()
		: true;
	const counterfactual = settings?.enableE4Probe ?? true;
	const useLiveLlm = settings?.useLiveLlm ?? false;
	const paceMs = settings?.playgroundPaceMs ?? 240;

	const playgroundRuns = useMemo(() => runs.filter((r) => r.source === 'playground'), [runs]);

	const displayRun: Run | null = useMemo(() => {
		if (activeRunId) return runs.find((r) => r.id === activeRunId) ?? null;
		return playgroundRuns[0] ?? null;
	}, [activeRunId, runs, playgroundRuns]);

	const activeCall: ToolCallRecord | null = useMemo(() => {
		if (!displayRun) return null;
		if (activeCallId) {
			const exact = displayRun.toolCalls.find((c) => c.id === activeCallId);
			if (exact) return exact;
		}
		const flagged = displayRun.toolCalls.find(
			(c) => c.decision === 'BLOCK' || c.decision === 'ASK'
		);
		return flagged ?? displayRun.toolCalls[0] ?? null;
	}, [displayRun, activeCallId]);

	const invalidateAfterRun = async () => {
		await Promise.all([
			queryClient.invalidateQueries({ queryKey: queryKeys.runs }),
			queryClient.invalidateQueries({ queryKey: queryKeys.analytics }),
			queryClient.invalidateQueries({ queryKey: queryKeys.health })
		]);
	};

	const runMutation = useMutation({
		mutationFn: () =>
			runScenarioAndSave({
				scenarioId: isCustomTask ? undefined : selectedScenario?.id,
				userTask: customTask.trim(),
				mode,
				counterfactual,
				useLiveLlm
			}),
		onSuccess: async (run) => {
			setError(null);
			setPairedResult(null);
			setActiveRunId(run.id);
			setAnimateRunId(run.id);
			setActiveCallId(null);
			setMobileTab('chat');
			await invalidateAfterRun();
		},
		onError: (err: Error) => setError(err.message)
	});

	const compareMutation = useMutation({
		mutationFn: () =>
			compareScenarioRun({
				scenarioId: isCustomTask ? undefined : selectedScenario?.id,
				userTask: customTask.trim(),
				counterfactual,
				useLiveLlm
			}),
		onSuccess: async (res) => {
			setError(null);
			setPairedResult(res);
			setActiveRunId(res.protected.id);
			setAnimateRunId(res.protected.id);
			setActiveCallId(null);
			setMobileTab('chat');
			await invalidateAfterRun();
		},
		onError: (err: Error) => setError(err.message)
	});

	const resolveMutation = useMutation({
		mutationFn: (vars: { runId: string; approve: boolean }) =>
			resolvePendingAsk(vars.runId, vars.approve),
		onSuccess: async (updated) => {
			setError(null);
			setActiveRunId(updated.id);
			setAnimateRunId(null);
			await invalidateAfterRun();
		},
		onError: (err: Error) => setError(err.message)
	});

	const handleSelectScenario = (scenarioId: string) => {
		const found = scenarios.find((s) => s.id === scenarioId);
		setSelectedScenarioId(scenarioId);
		if (found) setCustomTask(found.userTask);
		setError(null);
	};

	const handleReset = () => {
		if (selectedScenario) setCustomTask(selectedScenario.userTask);
		setPairedResult(null);
		setActiveCallId(null);
		setError(null);
	};

	const handleNewCustomPrompt = () => {
		setSelectedScenarioId('');
		setCustomTask('');
		setPairedResult(null);
		setActiveCallId(null);
		setError(null);
		setMobileTab('scenarios');
		window.requestAnimationFrame(() => {
			document.getElementById('playground-task')?.focus();
		});
	};

	const busy = runMutation.isPending || compareMutation.isPending;
	const inspectorDecision = activeCall?.decision ?? displayRun?.finalDecision;

	return (
		<div>
			<PageHeader
				eyebrow="Primary Demo"
				title="Agent Playground"
				description="Chat with the sandboxed agent while AgentShield and AEGIS enforce pre-execution security policies. Compare Baseline vs AEGIS-Protected runs, inspect argument-level provenance, and resolve ASK approvals live."
				actions={
					<>
						<SyntheticDataBadge />
						<Button asChild variant="outline" size="sm">
							<Link to="/trace">
								<GitBranch />
								Trace Explorer
							</Link>
						</Button>
					</>
				}
			/>

			{error ? (
				<div className="mb-4 flex items-start gap-2 rounded-lg border border-danger/25 bg-danger/[0.06] px-4 py-3 text-xs text-danger-fg">
					<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
					<span>{error}</span>
				</div>
			) : null}

			{/* Mobile / Tablet 3-panel segmented switcher */}
			<div
				role="tablist"
				aria-label="Playground panels"
				className="mb-3 grid grid-cols-3 gap-1 rounded-xl border border-border bg-surface p-1 shadow-sm xl:hidden"
			>
				{(
					[
						{ id: 'scenarios', label: 'Scenarios' },
						{ id: 'chat', label: 'Agent Chat' },
						{ id: 'inspector', label: 'Inspector' }
					] as const
				).map((tab) => {
					const active = mobileTab === tab.id;
					return (
						<button
							key={tab.id}
							type="button"
							role="tab"
							aria-selected={active}
							onClick={() => setMobileTab(tab.id)}
							className={cn(
								'flex min-h-[38px] items-center justify-center gap-1 rounded-lg px-2 py-1.5 text-[11px] font-semibold transition-colors sm:text-xs',
								active
									? 'bg-ink text-on-accent shadow-sm'
									: 'text-slate-600 hover:bg-slate-100 hover:text-navy'
							)}
						>
							<span className="truncate">{tab.label}</span>
							{tab.id === 'chat' && displayRun ? (
								<span
									className={cn(
										'rounded-full px-1.5 py-0.5 text-[9px] font-bold tabular-nums',
										active ? 'bg-surface/20 text-on-accent' : 'bg-slate-100 text-slate-600'
									)}
								>
									{displayRun.toolCalls.length}
								</span>
							) : null}
							{tab.id === 'inspector' && inspectorDecision && inspectorDecision !== 'UNINSPECTED' ? (
								<span
									className={cn(
										'rounded-full px-1.5 py-0.5 text-[9px] font-bold uppercase',
										inspectorDecision === 'BLOCK'
											? 'bg-danger/20 text-danger-fg'
											: inspectorDecision === 'ASK'
												? 'bg-warning/25 text-warning-fg'
												: 'bg-success/20 text-success-fg',
										active && 'bg-surface/20 text-on-accent'
									)}
								>
									{inspectorDecision}
								</span>
							) : null}
						</button>
					);
				})}
			</div>

			<div className="grid grid-cols-1 gap-4 xl:grid-cols-[310px_minmax(0,1fr)_390px] xl:items-start">
				<div className={cn(mobileTab !== 'scenarios' && 'hidden xl:block')}>
					<ScenarioSidebar
						task={customTask}
						onTaskChange={setCustomTask}
						isCustomTask={isCustomTask}
						mode={mode}
						onModeChange={setMode}
						kindFilter={kindFilter}
						onKindFilterChange={setKindFilter}
						scenarios={filteredScenarios}
						selectedScenarioId={selectedScenarioId}
						onSelectScenario={handleSelectScenario}
						busy={busy}
						runningSingle={runMutation.isPending}
						runningCompare={compareMutation.isPending}
						onRun={() => runMutation.mutate()}
						onCompare={() => compareMutation.mutate()}
						onReset={handleReset}
						onNewCustomPrompt={handleNewCustomPrompt}
					/>
				</div>

				<Card
					className={cn(
						'min-w-0 flex-col overflow-hidden',
						mobileTab === 'chat' ? 'flex' : 'hidden xl:flex'
					)}
				>
					<ChatThread
						displayRun={displayRun}
						recentRuns={playgroundRuns}
						activeCallId={activeCall?.id ?? null}
						onSelectRun={(id) => {
							setActiveRunId(id);
							setAnimateRunId(null);
							setActiveCallId(null);
						}}
						onSelectCall={setActiveCallId}
						onInspectMobile={() => setMobileTab('inspector')}
						pairedResult={pairedResult}
						paceMs={paceMs}
						animateRunId={animateRunId}
						busy={busy}
						resolving={resolveMutation.isPending}
						onResolveApproval={(runId, approve) =>
							resolveMutation.mutate({ runId, approve })
						}
					/>
					<ChatComposer
						value={customTask}
						onChange={setCustomTask}
						onSend={() => runMutation.mutate()}
						busy={busy}
						mode={mode}
						quickScenarios={scenarios}
						onSelectQuickScenario={handleSelectScenario}
						showSuggestions={!displayRun}
					/>
				</Card>

				<div className={cn(mobileTab !== 'inspector' && 'hidden xl:block')}>
					<SecurityInspector displayRun={displayRun} activeCall={activeCall} />
				</div>
			</div>
		</div>
	);
}
