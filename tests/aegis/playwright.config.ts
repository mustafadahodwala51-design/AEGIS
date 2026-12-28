import { defineConfig } from '@playwright/test';

export default defineConfig({
	testDir: '.',
	testMatch: '**/*.spec.ts',
	fullyParallel: false,
	workers: 1,
	retries: 0,
	timeout: 30_000,
	outputDir: '../../test-results/aegis-artifacts',
	reporter: [
		['list'],
		['html', { outputFolder: '../../playwright-report/aegis', open: 'never' }],
		['json', { outputFile: '../../test-results/aegis/results.json' }]
	],
	use: {
		baseURL: process.env.AEGIS_TEST_BASE_URL || 'http://127.0.0.1:18080',
		browserName: 'chromium',
		headless: true
	}
});
