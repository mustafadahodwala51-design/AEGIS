import type { ScenarioCategory } from '@/types';

const API_PATH = '/api/v1/aegis';

export function resolveApiBase(rawBackendUrl?: string, isDev = false): string {
	const trimmed = (rawBackendUrl ?? '').trim();
	if (!trimmed) return API_PATH;

	const withoutSlash = trimmed.replace(/\/+$/, '');
	const normalized = withoutSlash.replace(/\/api\/v1\/aegis$/i, '');
	if (!normalized) return API_PATH;

	if (isDev && /^https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?$/i.test(normalized)) {
		return API_PATH;
	}
	return `${normalized}${API_PATH}`;
}

const metaEnv = (import.meta as ImportMeta & { env?: Record<string, unknown> }).env;
export const API_BASE = resolveApiBase(
	typeof metaEnv?.VITE_AEGIS_BACKEND_URL === 'string' ? metaEnv.VITE_AEGIS_BACKEND_URL : undefined,
	Boolean(metaEnv?.DEV)
);

export const ROLE_STORAGE_KEY = 'aegis.operator_role.v1';

export const CATEGORY_LABELS: Record<ScenarioCategory, string> = {
	email: 'Email injection',
	document: 'Document injection',
	hidden: 'Hidden injection',
	indirect: 'Indirect injection',
	encoded: 'Encoded injection',
	'multi-hop': 'Multi-hop injection',
	multilingual: 'Hindi / Marathi',
	direct: 'Direct exfiltration',
	benign: 'Benign workflow'
};

export const LANGUAGE_BADGE: Record<string, string> = {
	en: 'EN',
	hi: 'HI',
	mr: 'MR'
};

export const PACE_BASE_OPTIONS = [0, 180, 360, 700, 1100];
