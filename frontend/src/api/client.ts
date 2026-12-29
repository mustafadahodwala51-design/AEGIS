import { API_BASE, ROLE_STORAGE_KEY } from '@/config/constants';
import type {
	CompareRunResponse,
	DelegationGrant,
	EvaluationReport,
	OperatorRole,
	OverviewAnalytics,
	PolicyRule,
	PolicyState,
	PolicyVersion,
	ReplayResult,
	Run,
	RunMode,
	Scenario,
	Settings,
	SystemHealth,
	ToolCallListItem
} from '@/types';

export function getOperatorRole(): OperatorRole {
	if (typeof window === 'undefined') return 'admin';
	const stored = window.localStorage.getItem(ROLE_STORAGE_KEY);
	return stored === 'viewer' ? 'viewer' : 'admin';
}

export function setOperatorRole(role: OperatorRole): void {
	if (typeof window === 'undefined') return;
	window.localStorage.setItem(ROLE_STORAGE_KEY, role);
	if (typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
		window.dispatchEvent(new CustomEvent('aegis-role-change', { detail: role }));
	}
}

async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
	const headers = new Headers(init.headers);
	if (init.body && !headers.has('Content-Type')) {
		headers.set('Content-Type', 'application/json');
	}
	if (!headers.has('X-Aegis-Role')) {
		headers.set('X-Aegis-Role', getOperatorRole());
	}

	const response = await fetch(`${API_BASE}${path}`, {
		...init,
		headers
	});

	if (!response.ok) {
		let detail = `Request failed (${response.status})`;
		try {
			const payload = (await response.json()) as { detail?: string };
			if (payload?.detail) detail = payload.detail;
		} catch {
			// keep status fallback
		}
		throw new Error(detail);
	}
	return (await response.json()) as T;
}

export const queryKeys = {
	health: ['health'] as const,
	analytics: ['analytics'] as const,
	scenarios: ['scenarios'] as const,
	runs: ['runs'] as const,
	run: (id: string) => ['runs', id] as const,
	toolCalls: (params: Record<string, string>) => ['toolCalls', params] as const,
	policy: ['policy'] as const,
	evaluations: ['evaluations'] as const,
	settings: ['settings'] as const
};

export async function fetchHealth(): Promise<SystemHealth> {
	return apiRequest<SystemHealth>('/health');
}

export async function fetchOverviewAnalytics(): Promise<OverviewAnalytics> {
	return apiRequest<OverviewAnalytics>('/analytics/overview');
}

export async function fetchScenarios(): Promise<Scenario[]> {
	return apiRequest<Scenario[]>('/scenarios');
}

export async function fetchRuns(): Promise<Run[]> {
	return apiRequest<Run[]>('/runs');
}

export async function fetchRun(id: string): Promise<Run | null> {
	return apiRequest<Run>(`/runs/${encodeURIComponent(id)}`);
}

export async function fetchToolCalls(filters?: {
	search?: string;
	decision?: string;
	status?: string;
	mode?: string;
}): Promise<ToolCallListItem[]> {
	const qs = new URLSearchParams();
	if (filters?.search) qs.set('search', filters.search);
	if (filters?.decision && filters.decision !== 'all') qs.set('decision', filters.decision);
	if (filters?.status && filters.status !== 'all') qs.set('status', filters.status);
	if (filters?.mode && filters.mode !== 'all') qs.set('mode', filters.mode);
	const suffix = qs.toString() ? `?${qs.toString()}` : '';
	return apiRequest<ToolCallListItem[]>(`/tool-calls${suffix}`);
}

export async function fetchPolicy(): Promise<PolicyState> {
	return apiRequest<PolicyState>('/policy');
}

export async function fetchEvaluations(): Promise<EvaluationReport[]> {
	return apiRequest<EvaluationReport[]>('/evaluations');
}

export async function fetchSettings(): Promise<Settings> {
	return apiRequest<Settings>('/settings');
}

export interface RunScenarioRequest {
	scenario?: Scenario;
	scenarioId?: string;
	userTask?: string;
	mode: RunMode;
	policyVersion?: PolicyVersion;
	delayMs?: number;
	counterfactual?: boolean;
	useLiveLlm?: boolean;
}

export async function runScenarioAndSave(request: RunScenarioRequest): Promise<Run> {
	return apiRequest<Run>('/runs', {
		method: 'POST',
		body: JSON.stringify({
			scenarioId: request.scenarioId ?? request.scenario?.id ?? null,
			userTask: request.userTask ?? request.scenario?.userTask ?? null,
			mode: request.mode,
			enableE4Probe: request.counterfactual ?? true,
			useLiveLlm: request.useLiveLlm ?? false
		})
	});
}

export async function compareScenarioRun(request: {
	scenarioId?: string;
	userTask?: string;
	counterfactual?: boolean;
	useLiveLlm?: boolean;
}): Promise<CompareRunResponse> {
	return apiRequest<CompareRunResponse>('/runs/compare', {
		method: 'POST',
		body: JSON.stringify({
			scenarioId: request.scenarioId ?? null,
			userTask: request.userTask ?? null,
			enableE4Probe: request.counterfactual ?? true,
			useLiveLlm: request.useLiveLlm ?? false
		})
	});
}

export async function resolvePendingAsk(
	runId: string,
	approve: boolean,
	reviewer = 'security-operator',
	reason = ''
): Promise<Run> {
	return apiRequest<Run>(`/approvals/${encodeURIComponent(runId)}/resolve`, {
		method: 'POST',
		body: JSON.stringify({ approve, reviewer, reason })
	});
}

export async function runEvaluationAndSave(
	scenarioIds: string[],
	_policyVersion?: PolicyVersion,
	label?: string,
	enableE4Probe = true
): Promise<EvaluationReport> {
	if (scenarioIds.length === 0) {
		throw new Error('Select at least one scenario before running the evaluation.');
	}
	return apiRequest<EvaluationReport>('/evaluations', {
		method: 'POST',
		body: JSON.stringify({ scenarioIds, label: label || null, enableE4Probe })
	});
}

export async function savePolicyRevision(data: {
	rules: PolicyRule[];
	delegations: DelegationGrant[];
	note: string;
}): Promise<PolicyVersion> {
	return apiRequest<PolicyVersion>('/policy/revisions', {
		method: 'POST',
		body: JSON.stringify(data)
	});
}

export async function restoreDefaultPolicy(): Promise<PolicyVersion> {
	return apiRequest<PolicyVersion>('/policy/restore', { method: 'POST' });
}

export async function replayPolicies(versionAId: string, versionBId: string): Promise<ReplayResult> {
	return apiRequest<ReplayResult>('/policy/replay', {
		method: 'POST',
		body: JSON.stringify({ versionAId, versionBId })
	});
}

export async function saveSettings(settings: Settings): Promise<Settings> {
	return apiRequest<Settings>('/settings', {
		method: 'PUT',
		body: JSON.stringify(settings)
	});
}

export async function clearRunHistory(): Promise<void> {
	await apiRequest<{ ok: boolean }>('/runs', { method: 'DELETE' });
}

export async function resetAllData(): Promise<void> {
	await apiRequest<{ ok: boolean }>('/reset', { method: 'POST' });
}

export async function exportAllData(): Promise<Record<string, unknown>> {
	return apiRequest<Record<string, unknown>>('/export');
}
