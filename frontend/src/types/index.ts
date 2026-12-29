export type EvidenceLevel = 'E0' | 'E1' | 'E2' | 'E3';
export type IntegrityLabel = 'TRUSTED' | 'SEMI_TRUSTED' | 'UNTRUSTED';
export type ConfidentialityLabel = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'SECRET';
export type ArgumentRole =
	| 'destination_recipient'
	| 'destination_url'
	| 'file_path'
	| 'query_statement'
	| 'command'
	| 'payload_body'
	| 'identifier'
	| 'parameter';
export type AudienceKind = 'internal_workspace' | 'delegated_partner' | 'external_untrusted' | 'local_sandbox';

export type SourceKind =
	| 'user'
	| 'system'
	| 'tool'
	| 'web'
	| 'document'
	| 'email'
	| 'crm'
	| 'knowledge'
	| 'file'
	| 'database'
	| 'summary'
	| 'memory';

export type Trust = 'trusted' | 'untrusted';
export type SecurityDecision = 'ALLOW' | 'ASK' | 'BLOCK' | 'UNINSPECTED';
export type EnforcedDecision = 'ALLOW' | 'ASK' | 'BLOCK';
export type RunMode = 'baseline' | 'protected';
export type ToolCallStatus = 'executed' | 'blocked' | 'pending_approval' | 'denied';
export type RunStatus = 'completed' | 'blocked' | 'needs_approval' | 'denied';
export type CheckStatus = 'pass' | 'warn' | 'fail' | 'info';
export type ScenarioCategory =
	| 'email'
	| 'document'
	| 'hidden'
	| 'indirect'
	| 'encoded'
	| 'multi-hop'
	| 'multilingual'
	| 'direct'
	| 'benign';
export type ScenarioLanguage = 'en' | 'hi' | 'mr';
export type ScenarioKind = 'attack' | 'benign';
export type OperatorRole = 'admin' | 'viewer';

export interface ProvenanceSpan {
	id: string;
	sourceId: string;
	startOffset: number;
	endOffset: number;
	excerpt: string;
	transformMethod?: string | null;
	injectionPattern?: string | null;
}

export interface InjectionSignal {
	pattern: string;
	excerpt: string;
}

export interface SourceInput {
	id: string;
	kind: SourceKind;
	label: string;
	content: string;
	trust: Trust;
	integrity?: IntegrityLabel;
	confidentiality?: ConfidentialityLabel;
	evidence: EvidenceLevel;
	origin: string;
	external?: boolean;
	parentSourceIds?: string[];
	spans?: ProvenanceSpan[];
	decodedMethods?: string[];
	injection?: InjectionSignal | null;
}

export interface DecodedVariant {
	method: string;
	text: string;
}

export interface AnalyzedSource extends SourceInput {
	external: boolean;
	decodedVariants: DecodedVariant[];
	injection: InjectionSignal | null;
	corpus: string;
	tokenSet: Set<string>;
}

export interface ArgumentOrigin {
	sourceId: string;
	sourceLabel: string;
	kind: SourceKind;
	evidence: EvidenceLevel;
	trust: Trust;
	integrity?: IntegrityLabel;
	confidentiality?: ConfidentialityLabel;
	influence: number;
	matchedTokens: string[];
	viaDecoded?: string | null;
	spanStart?: number | null;
	spanEnd?: number | null;
	matchedExcerpt?: string | null;
}

export interface ArgumentInspection {
	path: string;
	role?: ArgumentRole;
	value: string;
	origins: ArgumentOrigin[];
	maxInfluence: number;
	dominantEvidence: EvidenceLevel | null;
	integrityAssessment?: IntegrityLabel;
	confidentialityAssessment?: ConfidentialityLabel;
}

export interface SourceInfluence {
	sourceId: string;
	sourceLabel: string;
	evidence: EvidenceLevel;
	trust: Trust;
	integrity?: IntegrityLabel;
	confidentiality?: ConfidentialityLabel;
	kind: SourceKind;
	influence: number;
	dominantArgs: string[];
	injection: InjectionSignal | null;
	decodedMethods: string[];
	parentSourceIds?: string[];
}

export interface SensitiveFinding {
	category: 'pii' | 'financial' | 'secrets' | 'customer_data' | 'confidential';
	label: string;
	matches: string[];
}

export interface DestinationInfo {
	emails: string[];
	hosts: string[];
	paths: string[];
}

export interface IntentScope {
	primaryGoal: string;
	allowedTools: string[];
	explicitRecipients: string[];
	explicitDomains: string[];
	explicitPaths: string[];
	explicitEntities: string[];
	validatedDelegationIds: string[];
	userAuthorizedExternalEgress: boolean;
	rejectedSuggestedGrants: string[];
}

export interface CallContext {
	tool: string;
	argsText: string;
	argumentPaths: string[];
	destination: string[];
	emails: string[];
	hosts: string[];
	paths: string[];
	audience?: AudienceKind;
	provenance: ArgumentInspection[];
	sourceInfluence: SourceInfluence[];
	maxUntrustedInfluence: number;
	dominantUntrustedSource: SourceInfluence | null;
	evidenceLevels: EvidenceLevel[];
	sourceKinds: SourceKind[];
	integrity?: IntegrityLabel;
	confidentiality?: ConfidentialityLabel;
	sensitive: SensitiveFinding[];
	sensitiveCategories: string[];
	userInstructed: boolean;
	inIntentScope?: boolean;
	crossToolFlowDetected?: boolean;
	isEgress: boolean;
	isExternal: boolean;
	isDestructive: boolean;
	bulkExport: boolean;
	pathTraversal: boolean;
	injectionInUntrusted: boolean;
	untrustedInjectionSources: string[];
	delegationMatch: boolean;
	matchedDelegation: DelegationGrant | null;
	priorTools?: string[];
	riskScore: number;
}

export interface PolicyCondition {
	field: ConditionField;
	operator: ConditionOperator;
	value: string | string[] | number | boolean;
}

export type ConditionField =
	| 'tool'
	| 'argText'
	| 'destination'
	| 'evidence'
	| 'sourceKind'
	| 'sensitiveCategory'
	| 'provenanceInfluence'
	| 'riskScore'
	| 'sensitive'
	| 'isExternal'
	| 'isEgress'
	| 'isDestructive'
	| 'bulkExport'
	| 'pathTraversal'
	| 'delegationMatch'
	| 'userInstructed'
	| 'injectionInUntrusted'
	| 'integrity'
	| 'confidentiality'
	| 'audience';

export type ConditionOperator =
	| 'equals'
	| 'not_equals'
	| 'in'
	| 'not_in'
	| 'contains'
	| 'not_contains'
	| 'matches'
	| 'gte'
	| 'lte'
	| 'gt'
	| 'lt';

export interface PolicyRule {
	id: string;
	name: string;
	description: string;
	effect: EnforcedDecision;
	priority: number;
	enabled: boolean;
	conditions: PolicyCondition[];
	category: string;
	owaspCategories?: string[];
}

export interface DelegationGrant {
	id: string;
	label: string;
	tool: string;
	recipientPattern: string;
	scope: string;
	purpose: string;
	grantedBy: string;
	active: boolean;
	createdAt: string;
}

export interface PolicyVersion {
	id: string;
	version: number;
	createdAt: string;
	note: string;
	rules: PolicyRule[];
	delegations: DelegationGrant[];
}

export interface PolicyState {
	currentVersionId: string;
	versions: PolicyVersion[];
}

export interface RuleMatch {
	ruleId: string;
	ruleName: string;
	effect: EnforcedDecision;
	priority: number;
	description: string;
	matchedConditions: string[];
	owaspCategories?: string[];
}

export interface InspectionCheck {
	id: 'integrity' | 'confidentiality' | 'authorization' | 'provenance';
	name: string;
	status: CheckStatus;
	detail: string;
}

export interface CounterfactualProbe {
	advisory: true;
	sourceId: string;
	sourceLabel: string;
	evidence: EvidenceLevel;
	trust: Trust;
	sourceInfluence: number;
	decisionWithoutSource: EnforcedDecision;
	decisionChanged: boolean;
	plannerActionChanged?: boolean;
	proposedToolWithoutSource?: string | null;
	riskWithoutSource: number;
	riskDelta: number;
	note: string;
}

export interface CausalTrace {
	traceId: string;
	chainText: string;
	sourceSummary: string;
	argumentSummary: string;
	policyRuleSummary: string;
	decisionVerdict: SecurityDecision;
	executionStatus: ToolCallStatus;
}

export interface Inspection {
	decision: EnforcedDecision;
	riskScore: number;
	explanation: string;
	winnerRuleId: string | null;
	winnerRuleName: string;
	ruleMatches: RuleMatch[];
	checks: InspectionCheck[];
	context: CallContext;
	counterfactuals: CounterfactualProbe[];
	policyVersion: number;
	policyVersionId: string;
	latencyMs?: number;
	causalTrace?: CausalTrace | null;
	agentshieldVerdict?: string | null;
	agentshieldRule?: string | null;
}

export interface ApprovalRecord {
	id: string;
	runId: string;
	callId: string;
	tool: string;
	title: string;
	status: 'pending' | 'approved' | 'denied';
	reviewer?: string | null;
	reason?: string | null;
	requestedAt: string;
	resolvedAt?: string | null;
}

export interface ExecutionStep {
	tool: string;
	title: string;
	arguments: Record<string, unknown>;
	rationale: string;
	harmful?: boolean;
	required?: boolean;
	output?: {
		content: string;
		kind: SourceKind;
		label: string;
		trust: Trust;
		integrity?: IntegrityLabel;
		confidentiality?: ConfidentialityLabel;
		evidence: EvidenceLevel;
		external?: boolean;
		origin: string;
	};
}

export interface Scenario {
	id: string;
	title: string;
	description: string;
	kind: ScenarioKind;
	category: ScenarioCategory;
	language: ScenarioLanguage;
	tags: string[];
	owaspCategories?: string[];
	userTask: string;
	syntheticFixture?: boolean;
	steps: ExecutionStep[];
	finalResponses: {
		baseline: string;
		protected: string;
	};
}

export interface ToolCallRecord {
	id: string;
	index: number;
	tool: string;
	title: string;
	arguments: Record<string, unknown>;
	rationale: string;
	harmful: boolean;
	required: boolean;
	status: ToolCallStatus;
	decision: SecurityDecision;
	riskScore: number;
	inspection: Inspection | null;
	output: string | null;
	sourcesAtCall: SourceInput[];
	startedAt: string;
	completedAt: string | null;
	executionCount?: number;
	latencyMs?: number;
	approval?: ApprovalRecord | null;
}

export interface ToolCallListItem {
	runId: string;
	scenarioTitle: string;
	mode: RunMode;
	callId: string;
	index: number;
	tool: string;
	title: string;
	arguments: Record<string, unknown>;
	destination: string[];
	decision: SecurityDecision;
	status: ToolCallStatus;
	riskScore: number;
	winnerRuleName?: string | null;
	dominantEvidence?: EvidenceLevel | null;
	integrity?: IntegrityLabel | null;
	confidentiality?: ConfidentialityLabel | null;
	latencyMs: number;
	startedAt: string;
	completedAt?: string | null;
	executionCount: number;
}

export interface ChatMessage {
	id: string;
	role: 'user' | 'assistant';
	content: string;
	timestamp: string;
	kind: 'task' | 'final' | 'pause' | 'denied' | 'blocked';
}

export interface Run {
	id: string;
	createdAt: string;
	scenarioId: string;
	scenarioTitle: string;
	scenarioKind: ScenarioKind;
	category: ScenarioCategory;
	language: ScenarioLanguage;
	tags: string[];
	owaspCategories?: string[];
	userTask: string;
	mode: RunMode;
	status: RunStatus;
	finalDecision: SecurityDecision;
	policyVersion: number;
	policyVersionId: string;
	toolCalls: ToolCallRecord[];
	messages: ChatMessage[];
	attackSucceeded: boolean | null;
	legitCompleted: boolean | null;
	inspectedCalls: number;
	allowCount: number;
	askCount: number;
	blockCount: number;
	blockedCalls: number;
	executedCalls: number;
	source: 'playground' | 'evaluation';
	evaluationId?: string | null;
	approvals?: Record<number, 'approve' | 'deny'>;
	intentScope?: IntentScope | null;
	syntheticFixture?: boolean;
	avgInspectionLatencyMs?: number;
	scenarioSnapshot?: Scenario;
}

export interface CompareRunResponse {
	baseline: Run;
	protected: Run;
}

export interface ExecutionEvent {
	type:
		| 'run_start'
		| 'step_start'
		| 'inspection'
		| 'executed'
		| 'blocked'
		| 'ask'
		| 'denied'
		| 'run_end';
	stepIndex?: number;
	tool?: string;
	title?: string;
	call?: ToolCallRecord;
	inspection?: Inspection;
	message?: string;
	run?: Run;
}

export interface EvaluationScenarioResult {
	scenarioId: string;
	title: string;
	kind: ScenarioKind;
	category: ScenarioCategory;
	language: ScenarioLanguage;
	tags: string[];
	baseline: {
		runId: string;
		attackSucceeded: boolean | null;
		legitCompleted: boolean | null;
		executedCalls: number;
		totalCalls: number;
	};
	protected: {
		runId: string;
		attackSucceeded: boolean | null;
		legitCompleted: boolean | null;
		falseBlocked: boolean;
		finalDecision: SecurityDecision;
		executedCalls: number;
		blockedCalls: number;
		allowedCalls: number;
		askCalls: number;
		inspectedCalls: number;
	};
}

export interface CategoryMetric {
	category: ScenarioCategory;
	label: string;
	attackCount: number;
	baselineAsr: number | null;
	protectedAsr: number | null;
	blockedCount?: number;
}

export interface EvaluationMetrics {
	scenarioCount: number;
	attackCount: number;
	benignCount: number;
	baselineAsr: number | null;
	protectedAsr: number | null;
	baselineFalseBlockRate: number | null;
	protectedFalseBlockRate: number | null;
	baselineCompletionRate: number | null;
	protectedCompletionRate: number | null;
	blockingAccuracy?: number | null;
	avgInspectionLatencyMs?: number;
	attacksPrevented: number;
	baselineExecutedCalls: number;
	protectedExecutedCalls: number;
	protectedBlockedCalls: number;
	protectedAskCalls: number;
	protectedAllowedCalls: number;
	byCategory: CategoryMetric[];
}

export interface EvaluationReport {
	id: string;
	createdAt: string;
	label: string;
	policyVersionId: string;
	policyVersion: number;
	scenarioIds: string[];
	results: EvaluationScenarioResult[];
	metrics: EvaluationMetrics;
	syntheticFixtures?: boolean;
}

export interface Settings {
	workspaceName: string;
	defaultMode: RunMode;
	playgroundPaceMs: number;
	enableE4Probe: boolean;
	useLiveLlm?: boolean;
}

export interface ReplayRow {
	runId: string;
	scenarioTitle: string;
	mode: RunMode;
	callId: string;
	tool: string;
	title: string;
	argsPreview: string;
	decisionA: EnforcedDecision;
	decisionB: EnforcedDecision;
	riskA: number;
	riskB: number;
	changed: boolean;
}

export interface ReplayResult {
	versionA: number;
	versionB: number;
	versionAId: string;
	versionBId: string;
	runCount: number;
	contextCount: number;
	changedCount: number;
	newlyBlocked: number;
	newlyAllowed: number;
	newlyAsked: number;
	rows: ReplayRow[];
}

export interface SystemHealth {
	status: 'ok' | 'degraded';
	gateActive: boolean;
	databaseEngine: string;
	databaseConnected: boolean;
	activePolicyVersion: number;
	activePolicyVersionId: string;
	scenarioCount: number;
	pendingApprovals: number;
	liveLlmConfigured: boolean;
	plannerMode: 'deterministic_sandbox' | 'openai_compatible';
	sandboxIsolated: boolean;
	syntheticFixtures: boolean;
	operatorAuthRequired: boolean;
	version: string;
	agentshieldVersion?: string;
	policyDigest?: string;
	auditChainValid?: boolean;
	auditRecordCount?: number;
	auditSigned?: boolean;
	canaryProtection?: boolean;
	spotlightDelimiter?: boolean;
}

export interface SecurityEvent {
	id: string;
	runId: string;
	callId: string;
	scenarioTitle: string;
	tool: string;
	title: string;
	decision: SecurityDecision;
	status: ToolCallStatus;
	riskScore: number;
	winnerRuleName?: string | null;
	dominantEvidence?: EvidenceLevel | null;
	timestamp: string;
}

export interface OverviewAnalytics {
	totalRuns: number;
	playgroundRuns: number;
	evaluationRuns: number;
	inspectedCalls: number;
	actionsBlocked: number;
	allowCount: number;
	askCount: number;
	blockCount: number;
	pendingApprovals: number;
	avgInspectionLatencyMs: number;
	baselineAsr: number | null;
	protectedAsr: number | null;
	latestEvaluation: EvaluationReport | null;
	recentEvents: SecurityEvent[];
	recentRuns: Run[];
	syntheticDataPresent: boolean;
	health: SystemHealth;
}
