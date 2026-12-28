import { expect, test } from '@playwright/test';
import { authHeaders, ensureTestUsers, type TestAuthTokens } from './helpers';

let tokens: TestAuthTokens;

test.beforeAll(async ({ request }) => {
	tokens = await ensureTestUsers(request);
});

test.describe('Section 7: Settings, export, clear history & reset', () => {
	test('reads default settings and enforces admin-only writes', async ({ request }) => {
		const res = await request.get('/api/v1/aegis/settings', { headers: authHeaders(tokens.userToken) });
		expect(res.status()).toBe(200);
		const defaults = await res.json();
		expect(defaults.workspaceName).toBe('AEGIS');
		expect(defaults.defaultMode).toBe('protected');

		const userPut = await request.put('/api/v1/aegis/settings', {
			headers: authHeaders(tokens.userToken),
			data: { workspaceName: 'Nope', defaultMode: 'protected', playgroundPaceMs: 100, enableE4Probe: true }
		});
		expect(userPut.status()).toBe(403);

		const invalid = await request.put('/api/v1/aegis/settings', {
			headers: authHeaders(tokens.adminToken),
			data: { workspaceName: '', defaultMode: 'protected', playgroundPaceMs: -5, enableE4Probe: true }
		});
		expect(invalid.status()).toBe(422);

		const ok = await request.put('/api/v1/aegis/settings', {
			headers: authHeaders(tokens.adminToken),
			data: { workspaceName: 'AEGIS Lab', defaultMode: 'baseline', playgroundPaceMs: 120, enableE4Probe: false }
		});
		expect(ok.status()).toBe(200);
		expect((await ok.json()).workspaceName).toBe('AEGIS Lab');
	});

	test('enforces admin-only export, clear runs, and reset', async ({ request }) => {
		expect((await request.get('/api/v1/aegis/export', { headers: authHeaders(tokens.userToken) })).status()).toBe(403);
		expect((await request.delete('/api/v1/aegis/runs', { headers: authHeaders(tokens.userToken) })).status()).toBe(403);
		expect((await request.post('/api/v1/aegis/reset', { headers: authHeaders(tokens.userToken) })).status()).toBe(403);

		const exported = await request.get('/api/v1/aegis/export', { headers: authHeaders(tokens.adminToken) });
		expect(exported.status()).toBe(200);
		const payload = await exported.json();
		expect(typeof payload.exportedAt).toBe('string');
		expect(Array.isArray(payload.runs)).toBe(true);
		expect(payload.policy.versions.length).toBeGreaterThanOrEqual(1);

		const cleared = await request.delete('/api/v1/aegis/runs', { headers: authHeaders(tokens.adminToken) });
		expect(cleared.status()).toBe(200);
		const runsAfterClear = await (
			await request.get('/api/v1/aegis/runs', { headers: authHeaders(tokens.adminToken) })
		).json();
		expect(runsAfterClear.length).toBe(0);

		const reset = await request.post('/api/v1/aegis/reset', { headers: authHeaders(tokens.adminToken) });
		expect(reset.status()).toBe(200);
		const settingsAfterReset = await (
			await request.get('/api/v1/aegis/settings', { headers: authHeaders(tokens.adminToken) })
		).json();
		expect(settingsAfterReset.workspaceName).toBe('AEGIS');
		const policyAfterReset = await (
			await request.get('/api/v1/aegis/policy', { headers: authHeaders(tokens.adminToken) })
		).json();
		expect(policyAfterReset.versions.length).toBe(1);
		expect(policyAfterReset.versions[0].version).toBe(1);
	});
});
