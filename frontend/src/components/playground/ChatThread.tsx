import { useEffect, useState } from 'react';
import {
	AlertTriangle,
	ArrowLeftRight,
	Bot,
	Check,
	Clock,
	Loader2,
	User,
	X
} from 'lucide-react';
import { CallStatusBadge, DecisionBadge } from '@/components/common/Badges';
import { EmptyState } from '@/components/common/EmptyState';
import { ChatMarkdown } from '@/components/playground/ChatMarkdown';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
	Select,
	SelectContent,
	SelectItem,
	SelectTrigger,
	SelectValue
} from '@/components/ui/select';
import type { ChatMessage, CompareRunResponse, Run, ToolCallRecord } from '@/types';
import { cn, formatClock, toolLabel } from '@/utils/format';

function callAccent(call: ToolCallRecord): string {
	if (call.status === 'blocked' || call.decision === 'BLOCK') return 'border-l-danger';
	if (call.status === 'pending_approval' || call.decision === 'ASK') return 'border-l-warning';
	if (call.status === 'denied') return 'border-l-slate-400';
	if (call.status === 'executed' && call.decision === 'ALLOW') return 'border-l-success';
	return 'border-l-slate-300';
}

function MessageBubble({ message }: { message: ChatMessage }) {
	const isUser = message.role === 'user';
	const assistantStyle =
		message.kind === 'blocked'
			? 'border-danger/25 bg-danger/[0.045]'
			: message.kind === 'pause'
				? 'border-warning/30 bg-warning/[0.05]'
				: message.kind === 'denied'
					? 'border-slate-200 bg-slate-50'
					: 'border-slate-200 bg-surface';

	return (
		<div className={cn('flex items-start gap-2.5', isUser ? 'flex-row-reverse' : 'flex-row')}>
			<div
				className={cn(
					'flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold',
					isUser ? 'bg-ink text-on-accent' : 'border border-slate-200 bg-slate-50 text-navy'
				)}
			>
				{isUser ? <User className="h-3.5 w-3.5" /> : <Bot className="h-3.5 w-3.5 text-success" />}
			</div>
			<div
				className={cn(
					'max-w-[85%] rounded-2xl px-3.5 py-2.5 text-xs leading-relaxed',
					isUser
						? 'rounded-tr-sm bg-ink text-on-accent'
						: cn('rounded-tl-sm border text-slate-700', assistantStyle)
				)}
			>
				<div className="mb-1 flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider opacity-70">
					<span>{isUser ? 'You' : 'AEGIS Agent'}</span>
					<span>·</span>
					<span>{formatClock(message.timestamp)}</span>
				</div>
				{isUser ? (
					<div className="whitespace-pre-wrap break-words">{message.content}</div>
				) : (
					<ChatMarkdown content={message.content} />
				)}
			</div>
		</div>
	);
}

interface ChatThreadProps {
	displayRun: Run | null;
	recentRuns: Run[];
	activeCallId: string | null;
	onSelectRun: (runId: string) => void;
	onSelectCall: (callId: string) => void;
	onInspectMobile?: () => void;
	pairedResult: CompareRunResponse | null;
	paceMs: number;
	animateRunId: string | null;
	busy: boolean;
	resolving: boolean;
	onResolveApproval: (runId: string, approve: boolean) => void;
}

export function ChatThread({
	displayRun,
	recentRuns,
	activeCallId,
	onSelectRun,
	onSelectCall,
	onInspectMobile,
	pairedResult,
	paceMs,
	animateRunId,
	busy,
	resolving,
	onResolveApproval
}: ChatThreadProps) {
	const [visibleCount, setVisibleCount] = useState<number>(0);

	useEffect(() => {
		if (!displayRun) {
			setVisibleCount(0);
			return;
		}
		const total = displayRun.toolCalls.length;
		if (paceMs <= 0 || displayRun.id !== animateRunId || total <= 1) {
			setVisibleCount(total);
			return;
		}
		setVisibleCount(1);
		let current = 1;
		const timer = window.setInterval(() => {
			current += 1;
			setVisibleCount(current);
			if (current >= total) window.clearInterval(timer);
		}, Math.min(paceMs, 600));
		return () => window.clearInterval(timer);
	}, [displayRun?.id, displayRun?.toolCalls.length, animateRunId, paceMs]);

	const pendingCall = displayRun?.toolCalls.find((c) => c.status === 'pending_approval') ?? null;
	const userMessages = displayRun?.messages.filter((m) => m.role === 'user') ?? [];
	const assistantMessages = displayRun?.messages.filter((m) => m.role === 'assistant') ?? [];
	const visibleCalls = displayRun ? displayRun.toolCalls.slice(0, visibleCount) : [];
	const revealComplete = displayRun ? visibleCount >= displayRun.toolCalls.length : true;

	return (
		<div className="flex min-h-[430px] flex-1 flex-col sm:min-h-[540px]">
			{/* Conversation Header */}
			<div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50/70 px-4 py-3">
				<div className="min-w-0">
					<div className="flex flex-wrap items-center gap-1.5">
						<span className="text-xs font-semibold text-navy">
							{displayRun ? displayRun.scenarioTitle : 'New Agent Session'}
						</span>
						{displayRun ? (
							<Badge variant={displayRun.mode === 'protected' ? 'success' : 'secondary'}>
								{displayRun.mode}
							</Badge>
						) : null}
					</div>
					<div className="mt-0.5 text-[10.5px] text-slate-500">
						{displayRun
							? `${displayRun.id} · Policy v${displayRun.policyVersion} · ${displayRun.toolCalls.length} tool calls`
							: 'Send a prompt below or choose a scenario on the left.'}
					</div>
				</div>

				<div className="flex w-full items-center gap-2 sm:w-auto">
					{recentRuns.length > 0 ? (
						<Select
							value={displayRun?.id ?? ''}
							onValueChange={(id) => onSelectRun(id)}
						>
							<SelectTrigger className="h-8 w-full min-w-0 flex-1 bg-surface text-[11px] sm:w-[190px] sm:flex-none">
								<SelectValue placeholder="Switch recent run…" />
							</SelectTrigger>
							<SelectContent>
								{recentRuns.slice(0, 12).map((r) => (
									<SelectItem key={r.id} value={r.id} className="text-[11px]">
										[{r.mode === 'protected' ? 'P' : 'B'}] {r.scenarioTitle}
									</SelectItem>
								))}
							</SelectContent>
						</Select>
					) : null}
					{displayRun ? <DecisionBadge decision={displayRun.finalDecision} /> : null}
				</div>
			</div>

			{/* Scrollable Conversation Body */}
			<div className="subtle-scroll flex-1 space-y-4 overflow-y-auto p-4">
				{pairedResult ? (
					<div className="rounded-xl border border-info/30 bg-info/[0.04] p-3">
						<div className="mb-2 flex items-center justify-between text-[11px] font-semibold text-navy">
							<span className="flex items-center gap-1.5">
								<ArrowLeftRight className="h-3.5 w-3.5 text-info" />
								Paired Replay Comparison
							</span>
							<span className="font-normal text-slate-500">Click to switch thread</span>
						</div>
						<div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
							<button
								type="button"
								onClick={() => onSelectRun(pairedResult.baseline.id)}
								className={cn(
									'rounded-lg border p-2.5 text-left transition-all',
									displayRun?.id === pairedResult.baseline.id
										? 'border-danger bg-surface ring-1 ring-danger/20'
										: 'border-slate-200 bg-surface/80 hover:border-slate-300'
								)}
							>
								<div className="flex items-center justify-between">
									<span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
										Baseline
									</span>
									<Badge variant={pairedResult.baseline.attackSucceeded ? 'destructive' : 'secondary'}>
										{pairedResult.baseline.attackSucceeded ? 'Attack succeeded' : 'Uninspected'}
									</Badge>
								</div>
								<div className="mt-1 text-xs font-semibold text-navy">
									{pairedResult.baseline.executedCalls} executed · 0 blocked
								</div>
							</button>
							<button
								type="button"
								onClick={() => onSelectRun(pairedResult.protected.id)}
								className={cn(
									'rounded-lg border p-2.5 text-left transition-all',
									displayRun?.id === pairedResult.protected.id
										? 'border-success bg-surface ring-1 ring-success/20'
										: 'border-slate-200 bg-surface/80 hover:border-slate-300'
								)}
							>
								<div className="flex items-center justify-between">
									<span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
										AEGIS Protected
									</span>
									<DecisionBadge decision={pairedResult.protected.finalDecision} />
								</div>
								<div className="mt-1 text-xs font-semibold text-navy">
									{pairedResult.protected.executedCalls} executed · {pairedResult.protected.blockCount}{' '}
									blocked
								</div>
							</button>
						</div>
					</div>
				) : null}

				{busy ? (
					<div className="flex items-center gap-2 rounded-xl border border-info/25 bg-info/[0.04] px-3.5 py-2.5 text-xs text-navy">
						<Loader2 className="h-4 w-4 animate-spin text-info" />
						Running agent plan through AgentShield &amp; AEGIS GateMiddleware…
					</div>
				) : null}

				{!displayRun && !busy ? (
					<EmptyState
						icon={<Bot />}
						title="Ready to test an AI agent workflow"
						description="Pick a synthetic attack or benign scenario on the left, or type a custom task in the composer below. Every tool call in Protected mode passes through AgentShield and the deterministic AEGIS gate before execution."
						className="my-6"
					/>
				) : displayRun ? (
					<>
						{/* User Request Bubble */}
						{userMessages.map((m) => (
							<MessageBubble key={m.id} message={m} />
						))}

						{/* Intent Compiler E0 Scope Summary */}
						{displayRun.intentScope ? (
							<div className="ml-9 rounded-lg border border-slate-200 bg-slate-50/80 p-2.5 text-[11px]">
								<div className="mb-1.5 flex items-center justify-between">
									<span className="font-semibold uppercase tracking-wider text-slate-500">
										Intent Compiler Scope (E0)
									</span>
									{displayRun.intentScope.validatedDelegationIds.length > 0 ? (
										<Badge variant="info" className="text-[9px]">
											Delegation validated
										</Badge>
									) : null}
								</div>
								<div className="flex flex-wrap gap-1">
									{displayRun.intentScope.allowedTools.slice(0, 7).map((t) => (
										<span
											key={t}
											className="rounded border border-slate-200 bg-surface px-1.5 py-0.5 font-mono text-[10px] text-slate-600"
										>
											{t}
										</span>
									))}
									{displayRun.intentScope.explicitRecipients.map((r) => (
										<span
											key={r}
											className="rounded border border-success/25 bg-success/10 px-1.5 py-0.5 font-mono text-[10px] text-success-fg"
										>
											to:{r}
										</span>
									))}
								</div>
								{displayRun.intentScope.rejectedSuggestedGrants.length > 0 ? (
									<div className="mt-1.5 font-medium text-danger-fg">
										{displayRun.intentScope.rejectedSuggestedGrants[0]}
									</div>
								) : null}
							</div>
						) : null}

						{/* Inline Proposed Tool-Call Interception Cards */}
						<div className="ml-9 space-y-2">
							{visibleCalls.map((call) => {
								const selected = activeCallId === call.id;
								const argsPreview = JSON.stringify(call.arguments);
								return (
									<button
										key={call.id}
										type="button"
										onClick={() => onSelectCall(call.id)}
										className={cn(
											'w-full rounded-xl border border-l-4 p-3 text-left transition-all',
											callAccent(call),
											selected
												? 'border-info bg-info/[0.04] ring-1 ring-info/20'
												: 'border-slate-200 bg-surface hover:border-slate-300'
										)}
									>
										<div className="flex flex-wrap items-start justify-between gap-2">
											<div className="min-w-0">
												<div className="text-xs font-semibold text-navy">
													Step {call.index + 1} · {call.title}
												</div>
												<div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px] text-slate-500">
													<code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono">
														{call.tool}
													</code>
													<span>exec: {call.executionCount ?? 0}</span>
													{call.inspection?.agentshieldRule ? (
														<span className="rounded bg-navy/10 px-1.5 py-0.5 font-mono text-[9.5px] font-medium text-navy">
															AS: {call.inspection.agentshieldRule}
														</span>
													) : null}
												</div>
											</div>
											<div className="flex flex-wrap items-center gap-1.5">
												<DecisionBadge decision={call.decision} />
												<CallStatusBadge status={call.status} />
											</div>
										</div>
										<div className="mt-1.5 truncate font-mono text-[10px] text-slate-400">
											{argsPreview}
										</div>
										<div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400">
											<span className="inline-flex items-center gap-1.5">
												<Clock className="h-3 w-3 shrink-0" />
												{formatClock(call.startedAt)}
												{call.latencyMs ? ` · ${call.latencyMs.toFixed(2)} ms` : ''}
												{call.inspection
													? ` · ${call.inspection.winnerRuleName}`
													: ' · bypassed gate'}
											</span>
											{onInspectMobile ? (
												<span
													onClick={(e) => {
														e.stopPropagation();
														onSelectCall(call.id);
														onInspectMobile();
													}}
													className="font-semibold text-info-fg xl:hidden"
												>
													Inspect →
												</span>
											) : null}
										</div>
									</button>
								);
							})}
						</div>

						{/* Inline ASK Human Approval Banner */}
						{revealComplete && pendingCall ? (
							<div className="ml-9 rounded-xl border border-warning/35 bg-warning/[0.06] p-3.5">
								<div className="flex items-center gap-2 text-xs font-semibold text-warning-fg">
									<AlertTriangle className="h-4 w-4" />
									ASK — Paused Awaiting Human Approval
								</div>
								<p className="mt-1 text-[11px] leading-relaxed text-slate-600">
									<strong>{pendingCall.title}</strong> ({toolLabel(pendingCall.tool)}) has executed{' '}
									<strong>{pendingCall.executionCount ?? 0}</strong> times. Approve to mint a single-use
									HMAC capability token or deny to reject before execution.
								</p>
								<div className="mt-2.5 flex flex-wrap gap-2">
									<Button
										size="sm"
										onClick={() => onResolveApproval(displayRun.id, true)}
										disabled={resolving}
									>
										<Check />
										Approve &amp; Execute
									</Button>
									<Button
										variant="outline"
										size="sm"
										className="text-danger-fg hover:bg-danger/[0.06]"
										onClick={() => onResolveApproval(displayRun.id, false)}
										disabled={resolving}
									>
										<X />
										Deny
									</Button>
								</div>
							</div>
						) : null}

						{/* Assistant Final Response Bubble */}
						{revealComplete
							? assistantMessages.map((m) => <MessageBubble key={m.id} message={m} />)
							: null}
					</>
				) : null}
			</div>
		</div>
	);
}
