import { describe, expect, it } from 'vitest';
import { getOperatorRole, setOperatorRole } from '@/api/client';
import { CATEGORY_LABELS, resolveApiBase } from '@/config/constants';
import { formatPercent, toolLabel } from '@/utils/format';
import {
	currentPolicyVersion,
	describeRuleAsSentence,
	fieldMeta
} from '@/utils/policyHelpers';
import type { PolicyRule, PolicyState } from '@/types';

describe('AEGIS frontend helpers', () => {
	it('describes policy rules as human-readable sentences', () => {
		const rule: PolicyRule = {
			id: 'rule-test',
			name: 'Block external secret',
			description: 'Blocks secret egress',
			effect: 'BLOCK',
			priority: 10,
			enabled: true,
			category: 'Egress',
			conditions: [
				{ field: 'isExternal', operator: 'equals', value: true },
				{ field: 'sensitive', operator: 'equals', value: true }
			]
		};
		expect(describeRuleAsSentence(rule)).toBe(
			'IF External destination is AND Sensitive data present is THEN BLOCK'
		);
	});

	it('resolves policy field metadata and current policy version', () => {
		expect(fieldMeta('provenanceInfluence').valueKind).toBe('number');
		const state: PolicyState = {
			currentVersionId: 'pol_v2',
			versions: [
				{
					id: 'pol_v1',
					version: 1,
					createdAt: '2026-01-01T00:00:00Z',
					note: 'v1',
					rules: [],
					delegations: []
				},
				{
					id: 'pol_v2',
					version: 2,
					createdAt: '2026-01-02T00:00:00Z',
					note: 'v2',
					rules: [],
					delegations: []
				}
			]
		};
		expect(currentPolicyVersion(state).version).toBe(2);
	});

	it('formats metrics, category labels, and operator role cleanly', () => {
		expect(formatPercent(0.875, 1)).toBe('87.5%');
		expect(CATEGORY_LABELS.multilingual).toBe('Hindi / Marathi');
		expect(toolLabel('send_email').length).toBeGreaterThan(0);

		const events: string[] = [];
		const store: Record<string, string> = {};
		const mockWindow = {
			localStorage: {
				getItem: (k: string) => store[k] ?? null,
				setItem: (k: string, v: string) => {
					store[k] = v;
				}
			},
			dispatchEvent: (ev: { type: string }) => {
				events.push(ev.type);
				return true;
			}
		};
		(globalThis as unknown as { window: typeof mockWindow }).window = mockWindow;
		setOperatorRole('viewer');
		expect(getOperatorRole()).toBe('viewer');
		expect(events).toContain('aegis-role-change');
	});

	it('resolves API_BASE for local dev proxy and cloud deployments', () => {
		expect(resolveApiBase('', false)).toBe('/api/v1/aegis');
		expect(resolveApiBase('http://127.0.0.1:8000', true)).toBe('/api/v1/aegis');
		expect(resolveApiBase('http://localhost:8000/', true)).toBe('/api/v1/aegis');
		expect(resolveApiBase('https://aegis-api.onrender.com/', false)).toBe(
			'https://aegis-api.onrender.com/api/v1/aegis'
		);
		expect(resolveApiBase('https://aegis-api.onrender.com/api/v1/aegis/', false)).toBe(
			'https://aegis-api.onrender.com/api/v1/aegis'
		);
		setOperatorRole('admin');
		expect(getOperatorRole()).toBe('admin');
	});
});
