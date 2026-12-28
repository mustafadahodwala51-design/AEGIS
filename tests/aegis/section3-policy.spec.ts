import { expect, test } from '@playwright/test';
import { authHeaders, ensureTestUsers, type TestAuthTokens } from './helpers';

let tokens: TestAuthTokens;

test.beforeAll(async ({ request }) => {
	tokens = await ensureTestUsers(request);
});

test.describe('Section 3: Policy API & immutable versions', () => {
	test('seeds default v1 policy and allows verified user read', async ({ request }) => {
		const unauth = await request.get('/api/v1/aegis/policy');
		expect(unauth.status()).toBe(401);

		const pending = await request.get('/api/v1/aegis/policy', { headers: authHeaders(tokens.pendingToken) });
		expect(pending.status()).toBe(403);

		const res = await request.get('/api/v1/aegis/policy', { headers: authHeaders(tokens.userToken) });
		expect(res.status()).toBe(200);
		const body = await res.json();
		expect(body.versions.length).toBeGreaterThanOrEqual(1);
		expect(body.versions[0].version).toBe(1);
		expect(body.versions[0].rules.length).toBe(10);
		expect(body.versions[0].delegations.length).toBe(1);
	});

	test('user cannot create revisions or restore default (403)', async ({ request }) => {
		const rev = await request.post('/api/v1/aegis/policy/revisions', {
			headers: authHeaders(tokens.userToken),
			data: { rules: [], delegations: [], note: 'nope' }
		});
		expect(rev.status()).toBe(403);

		const restore = await request.post('/api/v1/aegis/policy/restore-default', {
			headers: authHeaders(tokens.userToken)
		});
		expect(restore.status()).toBe(403);
	});

	test('invalid policy rule payload returns 422', async ({ request }) => {
		const res = await request.post('/api/v1/aegis/policy/revisions', {
			headers: authHeaders(tokens.adminToken),
			data: {
				rules: [{ id: 'bad', name: 'bad', effect: 'INVALID', priority: -1, conditions: [] }],
				delegations: [],
				note: 'bad'
			}
		});
		expect(res.status()).toBe(422);
	});

	test('admin saves immutable revision v2 and restores default as v3 without mutating v1', async ({ request }) => {
		const initial = await (
			await request.get('/api/v1/aegis/policy', { headers: authHeaders(tokens.adminToken) })
		).json();
		const v1 = initial.versions[0];
		const v1RuleCount = v1.rules.length;
		const v1DelegCount = v1.delegations.length;

		const v2Res = await request.post('/api/v1/aegis/policy/revisions', {
			headers: authHeaders(tokens.adminToken),
			data: {
				rules: v1.rules,
				delegations: [
					...v1.delegations,
					{
						id: 'deleg-test-attacker',
						label: 'Temp test delegation',
						tool: 'send_email',
						recipientPattern: 'attacker@evil.example',
						scope: 'Test',
						purpose: 'Replay test',
						grantedBy: 'Admin',
						active: true,
						createdAt: ''
					}
				],
				note: 'Section 3 test revision'
			}
		});
		expect(v2Res.status()).toBe(200);
		const v2 = await v2Res.json();
		expect(v2.version).toBeGreaterThan(v1.version);
		expect(v2.delegations.length).toBe(v1DelegCount + 1);

		const restoreRes = await request.post('/api/v1/aegis/policy/restore-default', {
			headers: authHeaders(tokens.adminToken)
		});
		expect(restoreRes.status()).toBe(200);
		const v3 = await restoreRes.json();
		expect(v3.version).toBe(v2.version + 1);
		expect(v3.rules.length).toBe(10);
		expect(v3.delegations.length).toBe(1);

		// Confirm v1 stayed immutable
		const after = await (
			await request.get('/api/v1/aegis/policy', { headers: authHeaders(tokens.adminToken) })
		).json();
		expect(after.currentVersionId).toBe(v3.id);
		expect(after.versions[0].id).toBe(v1.id);
		expect(after.versions[0].rules.length).toBe(v1RuleCount);
		expect(after.versions[0].delegations.length).toBe(v1DelegCount);
	});
});
