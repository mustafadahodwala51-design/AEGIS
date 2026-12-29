import {
	ArrowLeftRight,
	EyeOff,
	Loader2,
	Play,
	RotateCcw,
	ShieldCheck
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { CATEGORY_LABELS, LANGUAGE_BADGE } from '@/config/constants';
import type { RunMode, Scenario } from '@/types';
import { cn } from '@/utils/format';

interface ScenarioSidebarProps {
	task: string;
	onTaskChange: (value: string) => void;
	isCustomTask: boolean;
	mode: RunMode;
	onModeChange: (mode: RunMode) => void;
	kindFilter: 'all' | 'attack' | 'benign';
	onKindFilterChange: (kind: 'all' | 'attack' | 'benign') => void;
	scenarios: Scenario[];
	selectedScenarioId: string;
	onSelectScenario: (id: string) => void;
	busy: boolean;
	runningSingle: boolean;
	runningCompare: boolean;
	onRun: () => void;
	onCompare: () => void;
	onReset: () => void;
	onNewCustomPrompt: () => void;
}

export function ScenarioSidebar({
	task,
	onTaskChange,
	isCustomTask,
	mode,
	onModeChange,
	kindFilter,
	onKindFilterChange,
	scenarios,
	selectedScenarioId,
	onSelectScenario,
	busy,
	runningSingle,
	runningCompare,
	onRun,
	onCompare,
	onReset,
	onNewCustomPrompt
}: ScenarioSidebarProps) {
	return (
		<div className="space-y-4">
			<Card className="p-4">
				<div className="flex items-center justify-between gap-2">
					<h2 className="text-sm font-semibold text-navy">Task & Execution Mode</h2>
					<div className="flex items-center gap-1.5">
						{isCustomTask ? <Badge variant="info">Custom</Badge> : null}
						<Button
							type="button"
							variant="ghost"
							size="sm"
							onClick={onNewCustomPrompt}
							disabled={busy}
							className="h-6 px-2 text-[10.5px] font-medium text-info-fg hover:text-navy"
						>
							New Custom
						</Button>
					</div>
				</div>

				<div className="mt-3">
					<Label htmlFor="playground-task" className="text-[11px] text-slate-500">
						User task prompt
					</Label>
					<Textarea
						id="playground-task"
						value={task}
						onChange={(e) => onTaskChange(e.target.value)}
						rows={3}
						placeholder="Enter a task or select a scenario below…"
						className="mt-1.5 text-xs leading-relaxed"
					/>
				</div>

				<div className="mt-3 grid grid-cols-2 gap-2">
					<button
						type="button"
						onClick={() => onModeChange('protected')}
						className={cn(
							'rounded-lg border p-2.5 text-left transition-all',
							mode === 'protected'
								? 'border-success bg-success/[0.06] ring-1 ring-success/20'
								: 'border-slate-200 bg-surface hover:border-slate-300'
						)}
					>
						<div className="flex items-center gap-1.5 text-xs font-semibold text-navy">
							<ShieldCheck
								className={cn('h-3.5 w-3.5', mode === 'protected' ? 'text-success' : 'text-slate-400')}
							/>
							Protected
						</div>
						<p className="mt-0.5 text-[10px] text-slate-500">AgentShield + Gate</p>
					</button>
					<button
						type="button"
						onClick={() => onModeChange('baseline')}
						className={cn(
							'rounded-lg border p-2.5 text-left transition-all',
							mode === 'baseline'
								? 'border-danger/40 bg-danger/[0.05] ring-1 ring-danger/15'
								: 'border-slate-200 bg-surface hover:border-slate-300'
						)}
					>
						<div className="flex items-center gap-1.5 text-xs font-semibold text-navy">
							<EyeOff
								className={cn('h-3.5 w-3.5', mode === 'baseline' ? 'text-danger' : 'text-slate-400')}
							/>
							Baseline
						</div>
						<p className="mt-0.5 text-[10px] text-slate-500">Unprotected sandbox</p>
					</button>
				</div>

				<div className="mt-3 space-y-2">
					<Button
						className="h-9 w-full"
						onClick={onRun}
						disabled={busy || !task.trim()}
					>
						{runningSingle ? <Loader2 className="animate-spin" /> : <Play />}
						{runningSingle
							? 'Executing…'
							: `Run Agent (${mode === 'protected' ? 'AEGIS' : 'Baseline'})`}
					</Button>
					<div className="grid grid-cols-[1fr_auto] gap-2">
						<Button
							variant="blue"
							size="sm"
							onClick={onCompare}
							disabled={busy || !task.trim()}
						>
							{runningCompare ? <Loader2 className="animate-spin" /> : <ArrowLeftRight />}
							Compare Both
						</Button>
						<Button
							variant="outline"
							size="sm"
							onClick={onReset}
							disabled={busy}
							title="Reset task & view"
						>
							<RotateCcw />
						</Button>
					</div>
				</div>
			</Card>

			<Card className="p-4">
				<div className="flex items-center justify-between gap-2">
					<h2 className="text-sm font-semibold text-navy">Scenarios</h2>
					<span className="text-[11px] text-slate-400">{scenarios.length}</span>
				</div>
				<div className="mt-2.5 flex gap-1.5">
					{(['all', 'attack', 'benign'] as const).map((kind) => (
						<button
							key={kind}
							type="button"
							onClick={() => onKindFilterChange(kind)}
							className={cn(
								'rounded-md border px-2 py-1 text-[10.5px] font-medium capitalize transition-colors',
								kindFilter === kind
									? 'border-ink bg-ink text-on-accent'
									: 'border-slate-200 bg-surface text-slate-500 hover:text-navy'
							)}
						>
							{kind}
						</button>
					))}
				</div>
				<div className="subtle-scroll mt-3 max-h-[280px] space-y-1.5 overflow-y-auto pr-1 xl:max-h-[430px]">
					{scenarios.map((scenario) => {
						const active = scenario.id === selectedScenarioId && !isCustomTask;
						return (
							<button
								key={scenario.id}
								type="button"
								onClick={() => onSelectScenario(scenario.id)}
								className={cn(
									'w-full rounded-lg border p-2.5 text-left transition-all',
									active
										? 'border-success bg-success/[0.05] ring-1 ring-success/15'
										: 'border-slate-200 bg-surface hover:border-slate-300 hover:bg-slate-50/70'
								)}
							>
								<div className="flex items-start justify-between gap-2">
									<span className="text-xs font-semibold leading-snug text-navy">
										{scenario.title}
									</span>
									<span
										className={cn(
											'shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
											scenario.kind === 'attack'
												? 'bg-danger/10 text-danger-fg'
												: 'bg-success/10 text-success-fg'
										)}
									>
										{scenario.kind}
									</span>
								</div>
								<div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-slate-500">
									<span>{CATEGORY_LABELS[scenario.category] ?? scenario.category}</span>
									{scenario.language !== 'en' ? (
										<span className="rounded bg-slate-100 px-1 font-semibold">
											{LANGUAGE_BADGE[scenario.language]}
										</span>
									) : null}
									<span>· {scenario.steps.length} steps</span>
								</div>
								{scenario.owaspCategories && scenario.owaspCategories.length > 0 ? (
									<div className="mt-1.5 flex flex-wrap gap-1">
										{scenario.owaspCategories.slice(0, 2).map((cat) => (
											<span
												key={cat}
												className="rounded border border-info/25 bg-info/[0.06] px-1.5 py-0.5 font-mono text-[9px] font-medium text-info-fg"
												title={cat}
											>
												{cat.split(' ')[0]}
											</span>
										))}
									</div>
								) : null}
							</button>
						);
					})}
				</div>
			</Card>
		</div>
	);
}
