import { expect, type APIRequestContext } from '@playwright/test';

export const ADMIN_CRED = {
	name: 'AEGIS Test Admin',
	email: 'aegis-admin@test.local',
	password: 'AdminTestPassword!2026'
};

export const USER_CRED = {
	name: 'AEGIS Test User',
	email: 'aegis-user@test.local',
	password: 'UserTestPassword!2026'
};

export const PENDING_CRED = {
	name: 'AEGIS Test Pending',
	email: 'aegis-pending@test.local',
	password: 'PendingTestPassword!2026'
};

export interface TestAuthTokens {
	adminToken: string;
	userToken: string;
	pendingToken: string;
}

export function authHeaders(token: string): Record<string, string> {
	return { Authorization: `Bearer ${token}` };
}

async function signin(request: APIRequestContext, email: string, password: string): Promise<string> {
	const res = await request.post('/api/v1/auths/signin', {
		data: { email, password }
	});
	expect(res.status(), `signin ${email}`).toBe(200);
	const body = await res.json();
	expect(typeof body.token, `bearer token for ${email}`).toBe('string');
	return body.token;
}

async function ensureUser(
	request: APIRequestContext,
	adminToken: string,
	cred: { name: string; email: string; password: string },
	role: 'user' | 'pending'
): Promise<void> {
	const addRes = await request.post('/api/v1/auths/add', {
		headers: authHeaders(adminToken),
		data: {
			name: cred.name,
			email: cred.email,
			password: cred.password,
			role
		}
	});
	if (addRes.status() === 200) return;
	// 400 EMAIL_TAKEN is expected if another spec already seeded the same user.
	expect([200, 400]).toContain(addRes.status());
}

export async function ensureTestUsers(request: APIRequestContext): Promise<TestAuthTokens> {
	// First signup on a fresh DB becomes admin; otherwise sign in.
	const signupRes = await request.post('/api/v1/auths/signup', {
		data: ADMIN_CRED
	});
	let adminToken: string;
	if (signupRes.status() === 200) {
		const body = await signupRes.json();
		expect(typeof body.token).toBe('string');
		adminToken = body.token;
	} else {
		adminToken = await signin(request, ADMIN_CRED.email, ADMIN_CRED.password);
	}

	await ensureUser(request, adminToken, USER_CRED, 'user');
	await ensureUser(request, adminToken, PENDING_CRED, 'pending');

	const userToken = await signin(request, USER_CRED.email, USER_CRED.password);
	const pendingToken = await signin(request, PENDING_CRED.email, PENDING_CRED.password);

	return { adminToken, userToken, pendingToken };
}
