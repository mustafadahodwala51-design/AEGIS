import type { ExecuteOptions } from './engine';
import type {
	DelegationGrant,
	EvaluationReport,
	ExecutionEvent,
	PolicyRule,
	PolicyState,
	PolicyVersion,
	ReplayResult,
	Run,
	Scenario,
	Settings
} from './types';

export const API_BASE = '/api/v1/aegis';

export class ApiError extends Error {
	status: number;
	code: 'offline' | 'unauthorized' | 'forbidden' | 'not_found' | 'conflict' | 'server' | 'client';

	constructor(message: string, status: number, code: ApiError['code']) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.code = code;
	}
}

export const queryKeys = {
	health: ['aegis', 'health'] as const,
	me: ['aegis', 'me'] as const,
	runs: ['runs'] as const,
	run: (id: string) => ['runs', id] as const,
	policy: ['policy'] as const,
	evaluations: ['evaluations'] as const,
	settings: ['settings'] as const
};

function authHeaders(): Record<string, string> {
	if (typeof window === 'undefined') return {};
	try {
		const token = window.localStorage.getItem('token') || window.localStorage.getItem('aegis.token');
		return token ? { Authorization: `Bearer ${token}` } : {};
	} catch {
		return {};
	}
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
	let res: Response;
	try {
		res = await fetch(`${API_BASE}${path}`, {
			...init,
			credentials: 'include',
			headers: {
				'Content-Type': 'application/json',
				...authHeaders(),
				...(init.headers ?? {})
			}
		});
	} catch {
		throw new ApiError('AEGIS backend is offline or unreachable.', 0, 'offline');
	}

	if (!res.ok) {
		let detail = `Request failed (${res.status})`;
		try {
			const body = await res.json();
			if (typeof body?.detail === 'string') detail = body.detail;
		} catch {
			/* ignore non-JSON error body */
		}
		const code: ApiError['code'] =
			res.status === 401
				? 'unauthorized'
				: res.status === 403
					? 'forbidden'
					: res.status === 404
						? 'not_found'
						: res.status === 409
							? 'conflict'
							: res.status >= 500
								? 'server'
								: 'client';
		throw new ApiError(detail, res.status, code);
	}

	return (await res.json()) as T;
}

function wait(ms: number): Promise<void> {
	if (ms <= 0) return Promise.resolve();
	return new Promise((resolve) => setTimeout(resolve, ms));
}

async function emitReplayEvents(run: Run, delayMs: number, onEvent?: ExecuteOptions['onEvent']): Promise<void> {
	if (!onEvent) return;
	onEvent({ type: 'run_start', message: `Starting ${run.mode} run for “${run.scenarioTitle}”` });
	await wait(delayMs);
	for (const call of run.toolCalls) {
		onEvent({ type: 'step_start', stepIndex: call.index, tool: call.tool, title: call.title });
		await wait(delayMs);
		if (call.inspection) {
			onEvent({
				type: 'inspection',
				stepIndex: call.index,
				tool: call.tool,
				title: call.title,
				inspection: call.inspection
			});
			await wait(Math.floor(delayMs / 2));
		}
		const eventType: ExecutionEvent['type'] =
			call.status === 'blocked'
				? 'blocked'
				: call.status === 'pending_approval'
					? 'ask'
					: call.status === 'denied'
						? 'denied'
						: 'executed';
		onEvent({
			type: eventType,
			stepIndex: call.index,
			tool: call.tool,
			title: call.title,
			call,
			inspection: call.inspection ?? undefined
		});
		await wait(Math.floor(delayMs / 2));
	}
	onEvent({ type: 'run_end', run });
}

export interface AegisHealth {
	status: string;
	service: string;
	version: string;
	simulated_tools_only: boolean;
}

export interface AegisActor {
	id: string;
	email: string;
	name: string;
	role: string;
	can_edit_policy: boolean;
	can_approve_calls: boolean;
	can_manage_data: boolean;
}

export async function fetchHealth(): Promise<AegisHealth> {
	return apiFetch<AegisHealth>('/health');
}

export async function fetchActor(): Promise<AegisActor> {
	return apiFetch<AegisActor>('/me');
}

export async function fetchRuns(): Promise<Run[]> {
	return apiFetch<Run[]>('/runs');
}

export async function fetchRun(id: string): Promise<Run | null> {
	try {
		return await apiFetch<Run>(`/runs/${encodeURIComponent(id)}`);
	} catch (err) {
		if (err instanceof ApiError && err.status === 404) return null;
		throw err;
	}
}

export async function fetchPolicy(): Promise<PolicyState> {
	return apiFetch<PolicyState>('/policy');
}

export async function fetchEvaluations(): Promise<EvaluationReport[]> {
	return apiFetch<EvaluationReport[]>('/evaluations');
}

export async function fetchSettings(): Promise<Settings> {
	return apiFetch<Settings>('/settings');
}

export interface RunScenarioRequest {
	scenario: Scenario;
	mode: Run['mode'];
	policyVersion: PolicyVersion;
	delayMs?: number;
	counterfactual?: boolean;
	onEvent?: ExecuteOptions['onEvent'];
}

export async function runScenarioAndSave(request: RunScenarioRequest): Promise<Run> {
	const run = await apiFetch<Run>('/runs', {
		method: 'POST',
		body: JSON.stringify({
			scenarioId: request.scenario.id,
			scenario: request.scenario,
			mode: request.mode,
			policyVersionId: request.policyVersion.id,
			counterfactual: request.counterfactual ?? true
		})
	});
	await emitReplayEvents(run, request.delayMs ?? 0, request.onEvent);
	return run;
}

export async function resolvePendingAsk(runId: string, approve: boolean): Promise<Run> {
	return apiFetch<Run>(`/runs/${encodeURIComponent(runId)}/approval`, {
		method: 'POST',
		body: JSON.stringify({ approve })
	});
}

export async function runEvaluationAndSave(
	scenarioIds: string[],
	policyVersion: PolicyVersion,
	label?: string
): Promise<EvaluationReport> {
	if (scenarioIds.length === 0) {
		throw new Error('Select at least one scenario before running the evaluation.');
	}
	return apiFetch<EvaluationReport>('/evaluations', {
		method: 'POST',
		body: JSON.stringify({
			scenarioIds,
			policyVersionId: policyVersion.id,
			label
		})
	});
}

export async function savePolicyRevision(data: {
	rules: PolicyRule[];
	delegations: DelegationGrant[];
	note: string;
}): Promise<PolicyVersion> {
	return apiFetch<PolicyVersion>('/policy/revisions', {
		method: 'POST',
		body: JSON.stringify(data)
	});
}

export async function restoreDefaultPolicy(): Promise<PolicyVersion> {
	return apiFetch<PolicyVersion>('/policy/restore-default', { method: 'POST' });
}

export async function replayPolicies(versionAId: string, versionBId: string): Promise<ReplayResult> {
	return apiFetch<ReplayResult>('/policy/replay', {
		method: 'POST',
		body: JSON.stringify({ versionAId, versionBId })
	});
}

export async function saveSettings(settings: Settings): Promise<Settings> {
	return apiFetch<Settings>('/settings', {
		method: 'PUT',
		body: JSON.stringify(settings)
	});
}

export async function clearRunHistory(): Promise<void> {
	await apiFetch<{ status: string }>('/runs', { method: 'DELETE' });
}

export async function resetAllData(): Promise<void> {
	await apiFetch<{ status: string }>('/reset', { method: 'POST' });
}

export async function exportAllData(): Promise<{
	exportedAt: string;
	runs: Run[];
	evaluations: EvaluationReport[];
	policy: PolicyState;
	settings: Settings;
}> {
	return apiFetch('/export');
}
