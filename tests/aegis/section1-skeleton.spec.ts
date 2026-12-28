import { expect, test } from '@playwright/test';
import { authHeaders, ensureTestUsers, PENDING_CRED, USER_CRED, type TestAuthTokens } from './helpers';

let tokens: TestAuthTokens;

test.beforeAll(async ({ request }) => {
	tokens = await ensureTestUsers(request);
});

test.describe('Section 1: AEGIS skeleton & auth', () => {
	test('GET /api/v1/aegis/health is public and returns expected payload', async ({ request }) => {
		const res = await request.get('/api/v1/aegis/health');
		expect(res.status()).toBe(200);
		const body = await res.json();
		expect(body).toEqual({
			status: 'ok',
			service: 'aegis',
			version: '0.1.0',
			simulated_tools_only: true
		});
	});

	test('GET /api/v1/aegis/me rejects unauthenticated and invalid tokens with 401', async ({ request }) => {
		const noAuth = await request.get('/api/v1/aegis/me');
		expect(noAuth.status()).toBe(401);

		const badAuth = await request.get('/api/v1/aegis/me', {
			headers: authHeaders('not-a-valid-jwt-token')
		});
		expect(badAuth.status()).toBe(401);
	});

	test('GET /api/v1/aegis/me rejects pending role with 403', async ({ request }) => {
		const res = await request.get('/api/v1/aegis/me', {
			headers: authHeaders(tokens.pendingToken)
		});
		expect(res.status()).toBe(403);
	});

	test('GET /api/v1/aegis/me allows verified user with limited capabilities', async ({ request }) => {
		const res = await request.get('/api/v1/aegis/me', {
			headers: authHeaders(tokens.userToken)
		});
		expect(res.status()).toBe(200);
		const body = await res.json();
		expect(body.email).toBe(USER_CRED.email);
		expect(body.role).toBe('user');
		expect(body.can_edit_policy).toBe(false);
		expect(body.can_approve_calls).toBe(false);
		expect(body.can_manage_data).toBe(false);
	});

	test('GET /api/v1/aegis/me allows admin with full capabilities', async ({ request }) => {
		const res = await request.get('/api/v1/aegis/me', {
			headers: authHeaders(tokens.adminToken)
		});
		expect(res.status()).toBe(200);
		const body = await res.json();
		expect(body.role).toBe('admin');
		expect(body.can_edit_policy).toBe(true);
		expect(body.can_approve_calls).toBe(true);
		expect(body.can_manage_data).toBe(true);
	});

	test('GET /api/v1/aegis/admin/check enforces admin-only access', async ({ request }) => {
		const unauth = await request.get('/api/v1/aegis/admin/check');
		expect(unauth.status()).toBe(401);

		const pending = await request.get('/api/v1/aegis/admin/check', {
			headers: authHeaders(tokens.pendingToken)
		});
		expect(pending.status()).toBe(403);

		const user = await request.get('/api/v1/aegis/admin/check', {
			headers: authHeaders(tokens.userToken)
		});
		expect(user.status()).toBe(403);

		const admin = await request.get('/api/v1/aegis/admin/check', {
			headers: authHeaders(tokens.adminToken)
		});
		expect(admin.status()).toBe(200);
		expect(await admin.json()).toEqual({ status: 'ok', role: 'admin' });
	});

	test('unknown route under /api/v1/aegis returns 404 and wrong method returns 405', async ({ request }) => {
		const notFound = await request.get('/api/v1/aegis/does-not-exist', {
			headers: authHeaders(tokens.adminToken)
		});
		expect(notFound.status()).toBe(404);

		const badMethod = await request.post('/api/v1/aegis/health', {
			data: { unexpected: true }
		});
		expect(badMethod.status()).toBe(405);
	});

	test('pending user fixture is genuinely pending', async ({ request }) => {
		// Sanity check that the test harness didn't silently promote pending to user/admin.
		const me = await request.get('/api/v1/auths/', {
			headers: authHeaders(tokens.pendingToken)
		});
		expect(me.status()).toBe(200);
		const body = await me.json();
		expect(body.email).toBe(PENDING_CRED.email);
		expect(body.role).toBe('pending');
	});
});
