import { Badge } from '@/components/ui/badge';
import {
	CALL_STATUS_META,
	CHECK_STATUS_META,
	cn,
	CONFIDENTIALITY_META,
	DECISION_META,
	EVIDENCE_META,
	INTEGRITY_META
} from '@/utils/format';
import type {
	CheckStatus,
	ConfidentialityLabel,
	EvidenceLevel,
	IntegrityLabel,
	SecurityDecision,
	ToolCallStatus
} from '@/types';

export function DecisionBadge({
	decision,
	className,
	size = 'default'
}: {
	decision: SecurityDecision;
	className?: string;
	size?: 'default' | 'lg';
}) {
	const meta = DECISION_META[decision];
	return (
		<span
			className={cn(
				'inline-flex items-center gap-1.5 rounded-full border font-semibold tracking-wide',
				size === 'lg' ? 'px-3 py-1 text-xs' : 'px-2.5 py-0.5 text-[11px] leading-5',
				meta.badge,
				className
			)}
		>
			<span className={cn('h-1.5 w-1.5 rounded-full', meta.dot)} />
			{meta.label}
		</span>
	);
}

export function EvidenceBadge({
	level,
	withLabel = false,
	className
}: {
	level: EvidenceLevel;
	withLabel?: boolean;
	className?: string;
}) {
	const meta = EVIDENCE_META[level];
	return (
		<Badge variant="outline" title={meta.label} className={cn('font-mono text-[10px] font-semibold', meta.badge, className)}>
			{withLabel ? meta.label : level}
		</Badge>
	);
}

export function E4AdvisoryBadge({ className }: { className?: string }) {
	return (
		<Badge
			variant="outline"
			className={cn('border-warning/30 bg-warning/10 font-mono text-[10px] text-warning-fg', className)}
		>
			E4 · Counterfactual (advisory)
		</Badge>
	);
}

export function CallStatusBadge({ status, className }: { status: ToolCallStatus; className?: string }) {
	const meta = CALL_STATUS_META[status];
	return (
		<Badge variant="outline" className={cn('font-medium', meta.className, className)}>
			{meta.label}
		</Badge>
	);
}

export function CheckStatusBadge({ status, className }: { status: CheckStatus; className?: string }) {
	const meta = CHECK_STATUS_META[status];
	return (
		<Badge variant="outline" className={cn('font-medium', meta.badge, className)}>
			{meta.label}
		</Badge>
	);
}

export function IntegrityBadge({ level, className }: { level: IntegrityLabel; className?: string }) {
	const meta = INTEGRITY_META[level];
	return (
		<Badge variant="outline" className={cn('font-mono text-[10px] font-semibold uppercase', meta.badge, className)}>
			{meta.label}
		</Badge>
	);
}

export function ConfidentialityBadge({ level, className }: { level: ConfidentialityLabel; className?: string }) {
	const meta = CONFIDENTIALITY_META[level];
	return (
		<Badge variant="outline" className={cn('font-mono text-[10px] font-semibold uppercase', meta.badge, className)}>
			{meta.label}
		</Badge>
	);
}

export function SyntheticDataBadge({ className }: { className?: string }) {
	return (
		<Badge
			variant="outline"
			title="Executed against isolated synthetic fixtures and mock outboxes — never touches real external targets."
			className={cn('border-cyanaccent/30 bg-cyanaccent/10 text-[10px] font-semibold text-cyanaccent-fg', className)}
		>
			Synthetic Sandbox Fixtures
		</Badge>
	);
}
