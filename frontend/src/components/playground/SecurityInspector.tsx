import { Link } from 'react-router-dom';
import { GitBranch, ShieldAlert, ShieldCheck } from 'lucide-react';
import {
	ConfidentialityBadge,
	DecisionBadge,
	EvidenceBadge,
	IntegrityBadge
} from '@/components/common/Badges';
import {
	ChecksList,
	CounterfactualPanel,
	DecisionSummary,
	MatchedRules
} from '@/components/security/InspectionParts';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import type { Run, ToolCallRecord } from '@/types';

interface SecurityInspectorProps {
	displayRun: Run | null;
	activeCall: ToolCallRecord | null;
}

export function SecurityInspector({ displayRun, activeCall }: SecurityInspectorProps) {
	const insp = activeCall?.inspection ?? null;

	return (
		<Card className="p-4 xl:sticky xl:top-6">
			<div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
				<div>
					<div className="text-[10px] font-bold uppercase tracking-[0.14em] text-info-fg">
						AEGIS Security Inspector
					</div>
					<h3 className="mt-0.5 text-sm font-semibold text-navy">
						{activeCall ? activeCall.tool : 'No call selected'}
					</h3>
				</div>
				{activeCall ? <DecisionBadge decision={activeCall.decision} /> : null}
			</div>

			{!activeCall ? (
				<div className="py-10 text-center text-xs text-slate-500">
					Select any proposed tool call in the conversation to inspect its arguments, provenance,
					AgentShield verdict, policy rule, and decision.
				</div>
			) : !insp ? (
				<div className="mt-4 space-y-3">
					<div className="rounded-lg border border-danger/25 bg-danger/[0.05] p-3 text-xs text-danger-fg">
						<ShieldAlert className="mb-1 inline h-4 w-4" /> Baseline mode bypassed the AEGIS runtime
						gate. This tool executed <strong>{activeCall.executionCount ?? 1}</strong> time(s)
						without provenance or policy checks.
					</div>
					<div>
						<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
							Arguments executed
						</div>
						<pre className="subtle-scroll mt-1 max-h-48 overflow-auto rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10.5px] text-slate-600">
							{JSON.stringify(activeCall.arguments, null, 2)}
						</pre>
					</div>
				</div>
			) : (
				<div className="subtle-scroll mt-4 max-h-[calc(100vh-170px)] space-y-4 overflow-y-auto pr-1">
					<DecisionSummary inspection={insp} />

					{/* AgentShield Reference Monitor Verdict */}
					{insp.agentshieldVerdict || insp.agentshieldRule ? (
						<div className="rounded-lg border border-slate-200 bg-slate-50/80 p-2.5 text-[11px]">
							<div className="flex items-center justify-between gap-2">
								<span className="inline-flex items-center gap-1.5 font-semibold text-navy">
									<ShieldCheck className="h-3.5 w-3.5 text-success" />
									AgentShield Core
								</span>
								<Badge
									variant={
										insp.agentshieldVerdict === 'deny'
											? 'destructive'
											: insp.agentshieldVerdict === 'ask'
												? 'warn'
												: 'secondary'
									}
									className="text-[9.5px] uppercase"
								>
									{insp.agentshieldVerdict ?? 'allow'}
								</Badge>
							</div>
							{insp.agentshieldRule ? (
								<div className="mt-1 font-mono text-[10px] text-slate-600">
									rule: {insp.agentshieldRule}
								</div>
							) : null}
						</div>
					) : null}

					<div className="grid grid-cols-2 gap-2 text-xs">
						<div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5">
							<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
								Integrity
							</div>
							<div className="mt-1">
								<IntegrityBadge level={insp.context.integrity ?? 'TRUSTED'} />
							</div>
						</div>
						<div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5">
							<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
								Confidentiality
							</div>
							<div className="mt-1">
								<ConfidentialityBadge level={insp.context.confidentiality ?? 'INTERNAL'} />
							</div>
						</div>
						<div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5">
							<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
								Audience
							</div>
							<div className="mt-1 font-mono text-[10.5px] font-semibold text-navy">
								{(insp.context.audience ?? 'local_sandbox').replace('_', ' ')}
							</div>
						</div>
						<div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5">
							<div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
								Tool Executions
							</div>
							<div className="mt-1 font-mono text-xs font-semibold text-navy">
								{activeCall.executionCount ?? 0}{' '}
								{activeCall.status === 'blocked' ? '(blocked)' : ''}
							</div>
						</div>
					</div>

					<div>
						<div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
							Tool-Call Arguments
						</div>
						<pre className="subtle-scroll max-h-36 overflow-auto rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-[10.5px] text-slate-600">
							{JSON.stringify(activeCall.arguments, null, 2)}
						</pre>
					</div>

					<div>
						<div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
							Argument Provenance &amp; Roles
						</div>
						<div className="space-y-2">
							{insp.context.provenance.map((arg) => (
								<div
									key={arg.path}
									className="rounded-lg border border-slate-200 bg-surface p-2.5 text-[11px]"
								>
									<div className="flex items-center justify-between gap-2">
										<code className="font-mono font-semibold text-navy">{arg.path}</code>
										<span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[9px] text-slate-500">
											{arg.role ?? 'parameter'}
										</span>
									</div>
									<div className="mt-1 truncate font-mono text-[10px] text-slate-500">
										{arg.value}
									</div>
									{arg.origins[0] ? (
										<div className="mt-1.5 flex flex-wrap items-center gap-1.5">
											<EvidenceBadge level={arg.origins[0].evidence} />
											<span className="truncate font-medium text-navy">
												{arg.origins[0].sourceLabel}
											</span>
											<span className="ml-auto font-semibold tabular-nums text-slate-600">
												{Math.round(arg.origins[0].influence * 100)}%
											</span>
										</div>
									) : null}
									{arg.origins[0]?.viaDecoded ? (
										<div className="mt-1 text-[10px] font-medium text-cyanaccent-fg">
											Transform: {arg.origins[0].viaDecoded}
										</div>
									) : null}
								</div>
							))}
						</div>
					</div>

					<div>
						<div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
							Matched Policy
						</div>
						<MatchedRules inspection={insp} />
					</div>

					<div>
						<div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
							Security Checks
						</div>
						<ChecksList checks={insp.checks} />
					</div>

					<CounterfactualPanel
						probes={insp.counterfactuals}
						baseDecision={insp.decision}
						baseRisk={insp.riskScore}
					/>

					{displayRun ? (
						<Button asChild variant="outline" size="sm" className="w-full">
							<Link
								to={`/trace?run=${encodeURIComponent(displayRun.id)}&call=${encodeURIComponent(activeCall.id)}`}
							>
								<GitBranch />
								Explore Causal Graph in Trace Explorer
							</Link>
						</Button>
					) : null}
				</div>
			)}
		</Card>
	);
}
