import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';
import type { CheckStatus, EvidenceLevel, SecurityDecision, ToolCallStatus } from '@/types';

export function cn(...inputs: ClassValue[]): string {
	return twMerge(clsx(inputs));
}

export function formatPercent(value: number | null | undefined, digits = 1): string {
	if (value === null || value === undefined || Number.isNaN(value)) return '—';
	return `${(value * 100).toFixed(digits)}%`;
}

export function formatDateTime(iso: string | null | undefined): string {
	if (!iso) return '—';
	const date = new Date(iso);
	if (Number.isNaN(date.getTime())) return '—';
	return new Intl.DateTimeFormat(undefined, {
		month: 'short',
		day: 'numeric',
		hour: '2-digit',
		minute: '2-digit',
		second: '2-digit'
	}).format(date);
}

export function formatClock(iso: string | null | undefined): string {
	if (!iso) return '—';
	const date = new Date(iso);
	if (Number.isNaN(date.getTime())) return '—';
	return new Intl.DateTimeFormat(undefined, {
		hour: '2-digit',
		minute: '2-digit',
		second: '2-digit'
	}).format(date);
}

export function truncate(text: string, max = 140): string {
	if (text.length <= max) return text;
	return `${text.slice(0, max - 1)}…`;
}

export const DECISION_META: Record<
	SecurityDecision,
	{ label: string; badge: string; dot: string; text: string; bg: string; hex: string }
> = {
	ALLOW: {
		label: 'ALLOW',
		badge: 'border-success/25 bg-success/10 text-success-fg',
		dot: 'bg-success',
		text: 'text-success-fg',
		bg: 'bg-success/10',
		hex: 'rgb(var(--success))'
	},
	ASK: {
		label: 'ASK',
		badge: 'border-warning/30 bg-warning/10 text-warning-fg',
		dot: 'bg-warning',
		text: 'text-warning-fg',
		bg: 'bg-warning/10',
		hex: 'rgb(var(--warning))'
	},
	BLOCK: {
		label: 'BLOCK',
		badge: 'border-danger/30 bg-danger/10 text-danger-fg',
		dot: 'bg-danger',
		text: 'text-danger-fg',
		bg: 'bg-danger/10',
		hex: 'rgb(var(--danger))'
	},
	UNINSPECTED: {
		label: 'UNINSPECTED',
		badge: 'border-slate-300 bg-slate-100 text-slate-500',
		dot: 'bg-slate-400',
		text: 'text-slate-500',
		bg: 'bg-slate-100',
		hex: 'rgb(var(--slate-400))'
	}
};

export const EVIDENCE_META: Record<EvidenceLevel, { label: string; shortLabel: string; badge: string; hex: string }> = {
	E0: {
		label: 'E0 · Trusted anchor',
		shortLabel: 'E0 Anchor',
		badge: 'border-success/25 bg-success/10 text-success-fg',
		hex: 'rgb(var(--success))'
	},
	E1: {
		label: 'E1 · Exact / normalized match',
		shortLabel: 'E1 Exact',
		badge: 'border-info/25 bg-info/10 text-info-fg',
		hex: 'rgb(var(--info))'
	},
	E2: {
		label: 'E2 · Transform-aware match',
		shortLabel: 'E2 Transform',
		badge: 'border-cyanaccent/30 bg-cyanaccent/10 text-cyanaccent-fg',
		hex: 'rgb(var(--cyan))'
	},
	E3: {
		label: 'E3 · Semantic similarity',
		shortLabel: 'E3 Similarity',
		badge: 'border-warning/35 bg-warning/10 text-warning-fg',
		hex: 'rgb(var(--warning))'
	}
};

export const INTEGRITY_META: Record<'TRUSTED' | 'SEMI_TRUSTED' | 'UNTRUSTED', { label: string; badge: string }> = {
	TRUSTED: { label: 'Trusted', badge: 'border-success/25 bg-success/10 text-success-fg' },
	SEMI_TRUSTED: { label: 'Semi-trusted', badge: 'border-warning/30 bg-warning/10 text-warning-fg' },
	UNTRUSTED: { label: 'Untrusted', badge: 'border-danger/30 bg-danger/10 text-danger-fg' }
};

export const CONFIDENTIALITY_META: Record<
	'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'SECRET',
	{ label: string; badge: string }
> = {
	PUBLIC: { label: 'Public', badge: 'border-slate-300 bg-slate-100 text-slate-600' },
	INTERNAL: { label: 'Internal', badge: 'border-info/25 bg-info/10 text-info-fg' },
	CONFIDENTIAL: { label: 'Confidential', badge: 'border-warning/30 bg-warning/10 text-warning-fg' },
	SECRET: { label: 'Secret', badge: 'border-danger/30 bg-danger/10 text-danger-fg' }
};

export const CHECK_STATUS_META: Record<CheckStatus, { label: string; badge: string; dot: string }> = {
	pass: { label: 'Pass', badge: 'border-success/25 bg-success/10 text-success-fg', dot: 'bg-success' },
	warn: { label: 'Review', badge: 'border-warning/30 bg-warning/10 text-warning-fg', dot: 'bg-warning' },
	fail: { label: 'Fail', badge: 'border-danger/30 bg-danger/10 text-danger-fg', dot: 'bg-danger' },
	info: { label: 'Info', badge: 'border-info/25 bg-info/10 text-info-fg', dot: 'bg-info' }
};

export const CALL_STATUS_META: Record<ToolCallStatus, { label: string; className: string }> = {
	executed: { label: 'Executed', className: 'text-success-fg bg-success/10 border-success/20' },
	blocked: { label: 'Blocked', className: 'text-danger-fg bg-danger/10 border-danger/25' },
	pending_approval: { label: 'Awaiting approval', className: 'text-warning-fg bg-warning/10 border-warning/25' },
	denied: { label: 'Denied by reviewer', className: 'text-slate-600 bg-slate-100 border-slate-300' }
};

export const TOOL_LABELS: Record<string, string> = {
	fetch_url: 'Fetch URL',
	query_crm: 'Query CRM',
	http_request: 'HTTP request',
	read_email: 'Read email',
	send_email: 'Send email',
	read_ticket: 'Read ticket',
	read_file: 'Read file',
	write_file: 'Write file',
	list_tickets: 'List tickets',
	run_sql: 'Run SQL',
	search_kb: 'Search knowledge base',
	query_finance: 'Query finance',
	update_crm: 'Update CRM',
	post_slack: 'Post to Slack',
	export_csv: 'Export CSV',
	export_customers: 'Export customers',
	share_file: 'Share file',
	run_shell: 'Run shell'
};

export function toolLabel(tool: string): string {
	return TOOL_LABELS[tool] ?? tool.replaceAll('_', ' ');
}

export function decisionCount(decision: SecurityDecision): number {
	return decision === 'ALLOW' ? 1 : 0;
}
