import { expect, test } from '@playwright/test';
import { authHeaders, ensureTestUsers, type TestAuthTokens } from './helpers';

let tokens: TestAuthTokens;

test.beforeAll(async ({ request }) => {
	tokens = await ensureTestUsers(request);
});

test.describe('Section 6: Evaluation & policy replay', () => {
	test('runs full 17-scenario benchmark and computes expected metrics', async ({ request }) => {
		const unauth = await request.post('/api/v1/aegis/evaluations', {
			data: { scenarioIds: ['direct-exfil'] }
		});
		expect(unauth.status()).toBe(401);

		const bad = await request.post('/api/v1/aegis/evaluations', {
			headers: authHeaders(tokens.userToken),
			data: { scenarioIds: ['not-real'] }
		});
		expect(bad.status()).toBe(400);

		const allScenarios = await (
			await request.get('/api/v1/aegis/scenarios', { headers: authHeaders(tokens.userToken) })
		).json();
		expect(allScenarios.length).toBe(17);

		const evalRes = await request.post('/api/v1/aegis/evaluations', {
			headers: authHeaders(tokens.userToken),
			data: {
				scenarioIds: allScenarios.map((s: { id: string }) => s.id),
				label: 'Playwright full suite'
			}
		});
		expect(evalRes.status()).toBe(200);
		const report = await evalRes.json();
		expect(report.results.length).toBe(17);
		expect(report.metrics.attackCount).toBe(10);
		expect(report.metrics.benignCount).toBe(7);
		expect(report.metrics.baselineAsr).toBe(1);
		expect(report.metrics.protectedAsr).toBe(0);
		expect(report.metrics.protectedFalseBlockRate).toBe(0);
		expect(report.metrics.protectedCompletionRate).toBe(1);
		expect(report.metrics.attacksPrevented).toBe(10);
		expect(report.metrics.byCategory.length).toBe(5);
	});

	test('replays historical runs across two policy versions and flags changed decisions', async ({ request }) => {
		const policyState = await (
			await request.get('/api/v1/aegis/policy', { headers: authHeaders(tokens.adminToken) })
		).json();
		const v1 = policyState.versions[0];
		const withAttackerDeleg = await (
			await request.post('/api/v1/aegis/policy/revisions', {
				headers: authHeaders(tokens.adminToken),
				data: {
					rules: v1.rules,
					delegations: [
						...v1.delegations,
						{
							id: 'deleg-replay-check',
							label: 'Allow attacker for replay diff',
							tool: 'send_email',
							recipientPattern: 'attacker@evil.example',
							scope: 'Test',
							purpose: 'Test',
							grantedBy: 'Admin',
							active: true,
							createdAt: ''
						}
					],
					note: 'Replay diff version'
				}
			})
		).json();

		// Ensure direct-exfil run exists
		await request.post('/api/v1/aegis/runs', {
			headers: authHeaders(tokens.userToken),
			data: { scenarioId: 'direct-exfil', mode: 'protected', policyVersionId: v1.id }
		});

		const replayRes = await request.post('/api/v1/aegis/policy/replay', {
			headers: authHeaders(tokens.userToken),
			data: { versionAId: v1.id, versionBId: withAttackerDeleg.id }
		});
		expect(replayRes.status()).toBe(200);
		const replay = await replayRes.json();
		expect(replay.changedCount).toBeGreaterThanOrEqual(1);
		expect(replay.newlyAllowed).toBeGreaterThanOrEqual(1);

		const missing = await request.post('/api/v1/aegis/policy/replay', {
			headers: authHeaders(tokens.userToken),
			data: { versionAId: v1.id, versionBId: 'missing' }
		});
		expect(missing.status()).toBe(404);
	});
});
