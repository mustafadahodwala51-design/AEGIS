import { expect, test } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { ensureTestUsers, type TestAuthTokens } from './helpers';

const UI_URL = process.env.AEGIS_TEST_UI_URL;
const SCREENSHOT_DIR = 'test-results/aegis-screenshots';

let tokens: TestAuthTokens;

test.beforeAll(async ({ request }) => {
	if (!UI_URL) return;
	tokens = await ensureTestUsers(request);
	mkdirSync(SCREENSHOT_DIR, { recursive: true });
});

test.describe('Section 8: aegis-console UI connected through Vite proxy', () => {
	test.skip(!UI_URL, 'Set AEGIS_TEST_UI_URL to run real-browser dashboard tests.');

	test('all 7 dashboard pages render cleanly with backend data and handle screenshots', async ({ page }) => {
		const pageErrors: string[] = [];
		page.on('pageerror', (err) => pageErrors.push(err.message));

		// Seed session token into localStorage before app loads.
		await page.addInitScript((token: string) => {
			window.localStorage.setItem('aegis.token', token);
		}, tokens.adminToken);

		const routes = [
			{ path: '/', heading: 'Security Overview', shot: '01-overview.png' },
			{ path: '/playground', heading: 'Agent Playground', shot: '02-playground.png' },
			{ path: '/monitor', heading: 'Execution Monitor', shot: '03-monitor.png' },
			{ path: '/trace', heading: 'Trace Explorer', shot: '04-trace.png' },
			{ path: '/policy', heading: 'Policy Rulebook', shot: '05-policy.png' },
			{ path: '/evaluation', heading: 'Evaluation Lab', shot: '06-evaluation.png' },
			{ path: '/settings', heading: 'Settings', shot: '07-settings.png' }
		];

		for (const r of routes) {
			await page.goto(`${UI_URL}${r.path}`);
			await expect(page.getByRole('heading', { name: r.heading })).toBeVisible({ timeout: 15_000 });
			await expect(page.getByText('AEGIS backend is offline')).toHaveCount(0);
			await expect(page.getByText('Sign in to AEGIS')).toHaveCount(0);
			await page.screenshot({ path: `${SCREENSHOT_DIR}/${r.shot}`, fullPage: true });
		}

		expect(pageErrors).toEqual([]);
	});

	test('shows sign-in banner when unauthenticated', async ({ page }) => {
		await page.goto(`${UI_URL}/`);
		await expect(page.getByText('Sign in to AEGIS to load policies, runs, and evaluations.')).toBeVisible({
			timeout: 15_000
		});
	});
});
