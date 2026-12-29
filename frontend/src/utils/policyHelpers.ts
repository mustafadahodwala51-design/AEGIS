import type {
	ConditionField,
	ConditionOperator,
	PolicyCondition,
	PolicyRule,
	PolicyState,
	PolicyVersion
} from '@/types';

export function deepClone<T>(value: T): T {
	return JSON.parse(JSON.stringify(value)) as T;
}

export function currentPolicyVersion(state: PolicyState): PolicyVersion {
	return (
		state.versions.find((v) => v.id === state.currentVersionId) ??
		state.versions[state.versions.length - 1]
	);
}

export interface PolicyFieldsMeta {
	field: ConditionField;
	label: string;
	valueKind: 'list' | 'number' | 'boolean' | 'string';
	operators: ConditionOperator[];
	options?: string[];
}

export const CONDITION_FIELDS: PolicyFieldsMeta[] = [
	{
		field: 'tool',
		label: 'Tool',
		valueKind: 'list',
		operators: ['in', 'not_in'],
		options: [
			'send_email',
			'http_request',
			'post_slack',
			'export_csv',
			'export_customers',
			'share_file',
			'run_sql',
			'run_shell',
			'write_file',
			'read_file',
			'query_crm',
			'update_crm'
		]
	},
	{
		field: 'sensitive',
		label: 'Contains sensitive data',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'isExternal',
		label: 'External destination',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'isEgress',
		label: 'Outbound / egress tool',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'isDestructive',
		label: 'Destructive action',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'bulkExport',
		label: 'Bulk export tool',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'pathTraversal',
		label: 'Path traversal',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'delegationMatch',
		label: 'Scoped delegation matches',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'userInstructed',
		label: 'Directly requested by user',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'injectionInUntrusted',
		label: 'Injection pattern in untrusted source',
		valueKind: 'boolean',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'provenanceInfluence',
		label: 'Max untrusted provenance influence',
		valueKind: 'number',
		operators: ['gte', 'lte', 'gt', 'lt']
	},
	{
		field: 'riskScore',
		label: 'Risk score',
		valueKind: 'number',
		operators: ['gte', 'lte', 'gt', 'lt']
	},
	{
		field: 'evidence',
		label: 'Evidence level present',
		valueKind: 'list',
		operators: ['contains', 'not_contains'],
		options: ['E0', 'E1', 'E2', 'E3']
	},
	{
		field: 'sourceKind',
		label: 'Contributing source kind',
		valueKind: 'list',
		operators: ['contains', 'not_contains'],
		options: ['user', 'system', 'tool', 'web', 'document', 'email', 'crm', 'knowledge', 'file']
	},
	{
		field: 'sensitiveCategory',
		label: 'Sensitive category',
		valueKind: 'list',
		operators: ['contains', 'not_contains'],
		options: ['pii', 'financial', 'secrets', 'customer_data', 'confidential']
	},
	{
		field: 'destination',
		label: 'Destination (email / host / path)',
		valueKind: 'string',
		operators: ['contains', 'not_contains', 'matches']
	},
	{
		field: 'argText',
		label: 'Argument text',
		valueKind: 'string',
		operators: ['contains', 'not_contains', 'matches']
	},
	{
		field: 'integrity',
		label: 'Integrity label',
		valueKind: 'string',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'confidentiality',
		label: 'Confidentiality label',
		valueKind: 'string',
		operators: ['equals', 'not_equals']
	},
	{
		field: 'audience',
		label: 'Destination audience',
		valueKind: 'string',
		operators: ['equals', 'not_equals']
	}
];

export function fieldMeta(field: ConditionField): PolicyFieldsMeta {
	return CONDITION_FIELDS.find((f) => f.field === field) ?? CONDITION_FIELDS[0];
}

const FIELD_PHRASES: Partial<Record<ConditionField, string>> = {
	tool: 'tool',
	sensitive: 'sensitive data present',
	isExternal: 'external destination',
	isEgress: 'outbound tool',
	isDestructive: 'destructive action',
	bulkExport: 'bulk export',
	pathTraversal: 'path traversal',
	delegationMatch: 'scoped delegation matches',
	userInstructed: 'directly requested by user',
	injectionInUntrusted: 'injection pattern in untrusted source',
	provenanceInfluence: 'untrusted provenance influence',
	riskScore: 'risk score',
	evidence: 'evidence level',
	sourceKind: 'source kind',
	sensitiveCategory: 'sensitive category',
	destination: 'destination',
	argText: 'argument text'
};

const OPERATOR_PHRASES: Record<ConditionOperator, string> = {
	equals: 'is',
	not_equals: 'is not',
	in: 'is one of',
	not_in: 'is not one of',
	contains: 'contains',
	not_contains: 'does not contain',
	matches: 'matches',
	gte: '≥',
	lte: '≤',
	gt: '>',
	lt: '<'
};

export function formatConditionValue(condition: PolicyCondition): string {
	if (Array.isArray(condition.value)) return condition.value.join(', ');
	return String(condition.value);
}

export function humanizeCondition(condition: PolicyCondition): string {
	const phrase = FIELD_PHRASES[condition.field] ?? condition.field;
	const op = OPERATOR_PHRASES[condition.operator];
	const value = formatConditionValue(condition);
	if (
		condition.field === 'tool' &&
		(condition.operator === 'in' || condition.operator === 'not_in')
	) {
		return `Tool ${op} [${value}]`;
	}
	if (typeof condition.value === 'boolean') {
		return `${phrase[0].toUpperCase()}${phrase.slice(1)} ${condition.operator === 'not_equals' ? (condition.value ? 'is not' : 'is') : condition.value ? 'is' : 'is not'}`;
	}
	return `${phrase[0].toUpperCase()}${phrase.slice(1)} ${op} ${value}`;
}

export function describeRuleAsSentence(rule: PolicyRule): string {
	if (rule.conditions.length === 0) return `IF any call THEN ${rule.effect}`;
	return `IF ${rule.conditions.map(humanizeCondition).join(' AND ')} THEN ${rule.effect}`;
}
