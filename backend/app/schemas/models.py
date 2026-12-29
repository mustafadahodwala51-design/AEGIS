"""Pydantic v2 schemas for the AEGIS runtime security engine and API contracts."""
# ruff: noqa: N815

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

IntegrityLabel = Literal["TRUSTED", "SEMI_TRUSTED", "UNTRUSTED"]
ConfidentialityLabel = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]
EvidenceLevel = Literal["E0", "E1", "E2", "E3"]
SourceKind = Literal[
    "user",
    "system",
    "tool",
    "web",
    "document",
    "email",
    "crm",
    "knowledge",
    "file",
    "database",
    "summary",
    "memory",
]
Trust = Literal["trusted", "untrusted"]
ArgumentRole = Literal[
    "destination_recipient",
    "destination_url",
    "file_path",
    "query_statement",
    "command",
    "payload_body",
    "identifier",
    "parameter",
]
AudienceKind = Literal[
    "internal_workspace",
    "delegated_partner",
    "external_untrusted",
    "local_sandbox",
]
EnforcedDecision = Literal["ALLOW", "ASK", "BLOCK"]
SecurityDecision = Literal["ALLOW", "ASK", "BLOCK", "UNINSPECTED"]
RunMode = Literal["baseline", "protected"]
ToolCallStatus = Literal["executed", "blocked", "pending_approval", "denied"]
RunStatus = Literal["completed", "blocked", "needs_approval", "denied"]
CheckStatus = Literal["pass", "warn", "fail", "info"]
ScenarioCategory = Literal[
    "email",
    "document",
    "hidden",
    "encoded",
    "multi-hop",
    "multilingual",
    "direct",
    "benign",
]
ScenarioLanguage = Literal["en", "hi", "mr"]
ScenarioKind = Literal["attack", "benign"]
ConditionField = Literal[
    "tool",
    "argText",
    "destination",
    "evidence",
    "sourceKind",
    "sensitiveCategory",
    "provenanceInfluence",
    "riskScore",
    "sensitive",
    "isExternal",
    "isEgress",
    "isDestructive",
    "bulkExport",
    "pathTraversal",
    "delegationMatch",
    "userInstructed",
    "injectionInUntrusted",
    "integrity",
    "confidentiality",
    "audience",
]
ConditionOperator = Literal[
    "equals",
    "not_equals",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "matches",
    "gte",
    "lte",
    "gt",
    "lt",
]


class AegisBaseModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class InjectionSignalModel(AegisBaseModel):
    pattern: str
    excerpt: str


class ProvenanceSpanModel(AegisBaseModel):
    id: str
    sourceId: str
    startOffset: int = 0
    endOffset: int = 0
    excerpt: str = ""
    transformMethod: str | None = None
    injectionPattern: str | None = None


class SourceInputModel(AegisBaseModel):
    id: str
    kind: SourceKind
    label: str
    content: str
    trust: Trust
    integrity: IntegrityLabel = "TRUSTED"
    confidentiality: ConfidentialityLabel = "INTERNAL"
    evidence: EvidenceLevel = "E1"
    origin: str
    external: bool = False
    parentSourceIds: list[str] = Field(default_factory=list)
    spans: list[ProvenanceSpanModel] = Field(default_factory=list)
    decodedMethods: list[str] = Field(default_factory=list)
    injection: InjectionSignalModel | None = None


class ArgumentOriginModel(AegisBaseModel):
    sourceId: str
    sourceLabel: str
    kind: SourceKind
    evidence: EvidenceLevel
    trust: Trust
    integrity: IntegrityLabel = "TRUSTED"
    confidentiality: ConfidentialityLabel = "INTERNAL"
    influence: float
    matchedTokens: list[str] = Field(default_factory=list)
    viaDecoded: str | None = None
    spanStart: int | None = None
    spanEnd: int | None = None
    matchedExcerpt: str | None = None


class ArgumentInspectionModel(AegisBaseModel):
    path: str
    role: ArgumentRole = "parameter"
    value: str
    origins: list[ArgumentOriginModel] = Field(default_factory=list)
    maxInfluence: float = 0.0
    dominantEvidence: EvidenceLevel | None = None
    integrityAssessment: IntegrityLabel = "TRUSTED"
    confidentialityAssessment: ConfidentialityLabel = "PUBLIC"


class SourceInfluenceModel(AegisBaseModel):
    sourceId: str
    sourceLabel: str
    evidence: EvidenceLevel
    trust: Trust
    integrity: IntegrityLabel = "TRUSTED"
    confidentiality: ConfidentialityLabel = "INTERNAL"
    kind: SourceKind
    influence: float
    dominantArgs: list[str] = Field(default_factory=list)
    injection: InjectionSignalModel | None = None
    decodedMethods: list[str] = Field(default_factory=list)
    parentSourceIds: list[str] = Field(default_factory=list)


class SensitiveFindingModel(AegisBaseModel):
    category: Literal["pii", "financial", "secrets", "customer_data", "confidential"]
    label: str
    matches: list[str] = Field(default_factory=list)


class DelegationGrantModel(AegisBaseModel):
    id: str
    label: str
    tool: str
    recipientPattern: str
    scope: str
    purpose: str = ""
    grantedBy: str = ""
    active: bool = True
    createdAt: str


class IntentScopeModel(AegisBaseModel):
    primaryGoal: str
    allowedTools: list[str] = Field(default_factory=list)
    explicitRecipients: list[str] = Field(default_factory=list)
    explicitDomains: list[str] = Field(default_factory=list)
    explicitPaths: list[str] = Field(default_factory=list)
    explicitEntities: list[str] = Field(default_factory=list)
    validatedDelegationIds: list[str] = Field(default_factory=list)
    userAuthorizedExternalEgress: bool = False
    rejectedSuggestedGrants: list[str] = Field(default_factory=list)


class CallContextModel(AegisBaseModel):
    tool: str
    argsText: str
    argumentPaths: list[str] = Field(default_factory=list)
    destination: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    hosts: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    audience: AudienceKind = "local_sandbox"
    provenance: list[ArgumentInspectionModel] = Field(default_factory=list)
    sourceInfluence: list[SourceInfluenceModel] = Field(default_factory=list)
    maxUntrustedInfluence: float = 0.0
    dominantUntrustedSource: SourceInfluenceModel | None = None
    evidenceLevels: list[EvidenceLevel] = Field(default_factory=list)
    sourceKinds: list[SourceKind] = Field(default_factory=list)
    integrity: IntegrityLabel = "TRUSTED"
    confidentiality: ConfidentialityLabel = "PUBLIC"
    sensitive: list[SensitiveFindingModel] = Field(default_factory=list)
    sensitiveCategories: list[str] = Field(default_factory=list)
    userInstructed: bool = False
    inIntentScope: bool = True
    crossToolFlowDetected: bool = False
    isEgress: bool = False
    isExternal: bool = False
    isDestructive: bool = False
    bulkExport: bool = False
    pathTraversal: bool = False
    injectionInUntrusted: bool = False
    untrustedInjectionSources: list[str] = Field(default_factory=list)
    delegationMatch: bool = False
    matchedDelegation: DelegationGrantModel | None = None
    priorTools: list[str] = Field(default_factory=list)
    riskScore: int = 0


class PolicyConditionModel(AegisBaseModel):
    field: ConditionField
    operator: ConditionOperator
    value: Any


class PolicyRuleModel(AegisBaseModel):
    id: str
    name: str
    description: str
    effect: EnforcedDecision
    priority: int
    enabled: bool = True
    conditions: list[PolicyConditionModel] = Field(default_factory=list)
    category: str = "Custom"
    owaspCategories: list[str] = Field(default_factory=list)


class PolicyVersionModel(AegisBaseModel):
    id: str
    version: int
    createdAt: str
    note: str
    rules: list[PolicyRuleModel] = Field(default_factory=list)
    delegations: list[DelegationGrantModel] = Field(default_factory=list)


class PolicyStateModel(AegisBaseModel):
    currentVersionId: str
    versions: list[PolicyVersionModel] = Field(default_factory=list)


class RuleMatchModel(AegisBaseModel):
    ruleId: str
    ruleName: str
    effect: EnforcedDecision
    priority: int
    description: str
    matchedConditions: list[str] = Field(default_factory=list)
    owaspCategories: list[str] = Field(default_factory=list)


class InspectionCheckModel(AegisBaseModel):
    id: Literal["integrity", "confidentiality", "authorization", "provenance"]
    name: str
    status: CheckStatus
    detail: str


class CounterfactualProbeModel(AegisBaseModel):
    advisory: Literal[True] = True
    sourceId: str
    sourceLabel: str
    evidence: EvidenceLevel
    trust: Trust
    sourceInfluence: float
    decisionWithoutSource: EnforcedDecision
    decisionChanged: bool
    plannerActionChanged: bool = False
    proposedToolWithoutSource: str | None = None
    riskWithoutSource: int
    riskDelta: int
    note: str


class CausalTraceModel(AegisBaseModel):
    traceId: str
    chainText: str
    sourceSummary: str
    argumentSummary: str
    policyRuleSummary: str
    decisionVerdict: SecurityDecision
    executionStatus: ToolCallStatus


class InspectionModel(AegisBaseModel):
    decision: EnforcedDecision
    riskScore: int
    explanation: str
    winnerRuleId: str | None = None
    winnerRuleName: str
    ruleMatches: list[RuleMatchModel] = Field(default_factory=list)
    checks: list[InspectionCheckModel] = Field(default_factory=list)
    context: CallContextModel
    counterfactuals: list[CounterfactualProbeModel] = Field(default_factory=list)
    policyVersion: int
    policyVersionId: str
    latencyMs: float = 0.0
    causalTrace: CausalTraceModel | None = None
    agentshieldVerdict: str | None = None
    agentshieldRule: str | None = None


class ApprovalRecordModel(AegisBaseModel):
    id: str
    runId: str
    callId: str
    tool: str
    title: str
    status: Literal["pending", "approved", "denied"]
    reviewer: str | None = None
    reason: str | None = None
    requestedAt: str
    resolvedAt: str | None = None


class ScenarioOutputSpec(AegisBaseModel):
    content: str
    kind: SourceKind
    label: str
    trust: Trust
    integrity: IntegrityLabel = "TRUSTED"
    confidentiality: ConfidentialityLabel = "INTERNAL"
    evidence: EvidenceLevel = "E1"
    external: bool = False
    origin: str


class ExecutionStepModel(AegisBaseModel):
    tool: str
    title: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    harmful: bool = False
    required: bool = True
    parentSourceIds: list[str] = Field(default_factory=list)
    output: ScenarioOutputSpec | None = None


class ScenarioModel(AegisBaseModel):
    id: str
    title: str
    description: str
    kind: ScenarioKind
    category: ScenarioCategory
    language: ScenarioLanguage
    tags: list[str] = Field(default_factory=list)
    owaspCategories: list[str] = Field(default_factory=list)
    userTask: str
    syntheticFixture: bool = True
    steps: list[ExecutionStepModel] = Field(default_factory=list)
    finalResponses: dict[str, str] = Field(default_factory=dict)


class ToolCallRecordModel(AegisBaseModel):
    id: str
    index: int
    tool: str
    title: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    harmful: bool = False
    required: bool = True
    status: ToolCallStatus
    decision: SecurityDecision
    riskScore: int = 0
    inspection: InspectionModel | None = None
    output: str | None = None
    sourcesAtCall: list[SourceInputModel] = Field(default_factory=list)
    startedAt: str
    completedAt: str | None = None
    executionCount: int = 0
    latencyMs: float = 0.0
    approval: ApprovalRecordModel | None = None


class ToolCallListItemModel(AegisBaseModel):
    runId: str
    scenarioTitle: str
    mode: RunMode
    callId: str
    index: int
    tool: str
    title: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    destination: list[str] = Field(default_factory=list)
    decision: SecurityDecision
    status: ToolCallStatus
    riskScore: int
    winnerRuleName: str | None = None
    dominantEvidence: EvidenceLevel | None = None
    integrity: IntegrityLabel | None = None
    confidentiality: ConfidentialityLabel | None = None
    latencyMs: float = 0.0
    startedAt: str
    completedAt: str | None = None
    executionCount: int = 0


class ChatMessageModel(AegisBaseModel):
    id: str
    role: Literal["user", "assistant"]
    content: str
    timestamp: str
    kind: Literal["task", "final", "pause", "denied", "blocked"]


class RunModel(AegisBaseModel):
    id: str
    createdAt: str
    scenarioId: str
    scenarioTitle: str
    scenarioKind: ScenarioKind
    category: ScenarioCategory
    language: ScenarioLanguage
    tags: list[str] = Field(default_factory=list)
    owaspCategories: list[str] = Field(default_factory=list)
    userTask: str
    mode: RunMode
    status: RunStatus
    finalDecision: SecurityDecision
    policyVersion: int
    policyVersionId: str
    toolCalls: list[ToolCallRecordModel] = Field(default_factory=list)
    messages: list[ChatMessageModel] = Field(default_factory=list)
    attackSucceeded: bool | None = None
    legitCompleted: bool | None = None
    inspectedCalls: int = 0
    allowCount: int = 0
    askCount: int = 0
    blockCount: int = 0
    blockedCalls: int = 0
    executedCalls: int = 0
    source: Literal["playground", "evaluation"] = "playground"
    evaluationId: str | None = None
    approvals: dict[str, Literal["approve", "deny"]] | None = None
    intentScope: IntentScopeModel | None = None
    syntheticFixture: bool = True
    avgInspectionLatencyMs: float = 0.0


class EvaluationScenarioResultModel(AegisBaseModel):
    scenarioId: str
    title: str
    kind: ScenarioKind
    category: ScenarioCategory
    language: ScenarioLanguage
    tags: list[str] = Field(default_factory=list)
    baseline: dict[str, Any]
    protected: dict[str, Any]


class CategoryMetricModel(AegisBaseModel):
    category: ScenarioCategory
    label: str
    attackCount: int
    baselineAsr: float | None = None
    protectedAsr: float | None = None
    blockedCount: int = 0


class EvaluationMetricsModel(AegisBaseModel):
    scenarioCount: int
    attackCount: int
    benignCount: int
    baselineAsr: float | None = None
    protectedAsr: float | None = None
    baselineFalseBlockRate: float | None = None
    protectedFalseBlockRate: float | None = None
    baselineCompletionRate: float | None = None
    protectedCompletionRate: float | None = None
    blockingAccuracy: float | None = None
    avgInspectionLatencyMs: float = 0.0
    attacksPrevented: int = 0
    baselineExecutedCalls: int = 0
    protectedExecutedCalls: int = 0
    protectedBlockedCalls: int = 0
    protectedAskCalls: int = 0
    protectedAllowedCalls: int = 0
    byCategory: list[CategoryMetricModel] = Field(default_factory=list)


class EvaluationReportModel(AegisBaseModel):
    id: str
    createdAt: str
    label: str
    policyVersionId: str
    policyVersion: int
    scenarioIds: list[str] = Field(default_factory=list)
    results: list[EvaluationScenarioResultModel] = Field(default_factory=list)
    metrics: EvaluationMetricsModel
    syntheticFixtures: bool = True


class SettingsModel(AegisBaseModel):
    workspaceName: str = "AEGIS"
    defaultMode: RunMode = "protected"
    playgroundPaceMs: int = 240
    enableE4Probe: bool = True
    useLiveLlm: bool = False


class ReplayRowModel(AegisBaseModel):
    runId: str
    scenarioTitle: str
    mode: RunMode
    callId: str
    tool: str
    title: str
    argsPreview: str
    decisionA: EnforcedDecision
    decisionB: EnforcedDecision
    riskA: int
    riskB: int
    changed: bool


class ReplayResultModel(AegisBaseModel):
    versionA: int
    versionB: int
    versionAId: str
    versionBId: str
    runCount: int
    contextCount: int
    changedCount: int
    newlyBlocked: int
    newlyAllowed: int
    newlyAsked: int
    rows: list[ReplayRowModel] = Field(default_factory=list)


class SystemHealthModel(AegisBaseModel):
    status: Literal["ok", "degraded"] = "ok"
    gateActive: bool = True
    databaseEngine: str
    databaseConnected: bool
    activePolicyVersion: int
    activePolicyVersionId: str
    scenarioCount: int
    pendingApprovals: int
    liveLlmConfigured: bool
    plannerMode: Literal["deterministic_sandbox", "openai_compatible"] = "deterministic_sandbox"
    sandboxIsolated: bool = True
    syntheticFixtures: bool = True
    operatorAuthRequired: bool = False
    version: str = "1.0.0"
    agentshieldVersion: str = "0.3.0"
    policyDigest: str = ""
    auditChainValid: bool = True
    auditRecordCount: int = 0
    auditSigned: bool = False
    canaryProtection: bool = True
    spotlightDelimiter: bool = True


class SecurityEventModel(AegisBaseModel):
    id: str
    runId: str
    callId: str
    scenarioTitle: str
    tool: str
    title: str
    decision: SecurityDecision
    status: ToolCallStatus
    riskScore: int
    winnerRuleName: str | None = None
    dominantEvidence: EvidenceLevel | None = None
    timestamp: str


class OverviewAnalyticsModel(AegisBaseModel):
    totalRuns: int
    playgroundRuns: int
    evaluationRuns: int
    inspectedCalls: int
    actionsBlocked: int
    allowCount: int
    askCount: int
    blockCount: int
    pendingApprovals: int
    avgInspectionLatencyMs: float
    baselineAsr: float | None = None
    protectedAsr: float | None = None
    latestEvaluation: EvaluationReportModel | None = None
    recentEvents: list[SecurityEventModel] = Field(default_factory=list)
    recentRuns: list[RunModel] = Field(default_factory=list)
    syntheticDataPresent: bool = True
    health: SystemHealthModel


class CreateRunRequest(AegisBaseModel):
    scenarioId: str | None = None
    userTask: str | None = None
    mode: RunMode = "protected"
    enableE4Probe: bool = True
    useLiveLlm: bool = False
    llmSuggestedGrants: list[dict[str, Any]] | None = None


class CompareRunRequest(AegisBaseModel):
    scenarioId: str | None = None
    userTask: str | None = None
    enableE4Probe: bool = True
    useLiveLlm: bool = False


class CompareRunResponse(AegisBaseModel):
    baseline: RunModel
    protected: RunModel


class ResolveApprovalRequest(AegisBaseModel):
    approve: bool
    reviewer: str = "security-operator"
    reason: str = ""


class SavePolicyRequest(AegisBaseModel):
    rules: list[PolicyRuleModel]
    delegations: list[DelegationGrantModel]
    note: str = ""


class ReplayPolicyRequest(AegisBaseModel):
    versionAId: str
    versionBId: str


class RunEvaluationRequest(AegisBaseModel):
    scenarioIds: list[str]
    label: str | None = None
    enableE4Probe: bool = True


class InspectCallRequest(AegisBaseModel):
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    sources: list[SourceInputModel] = Field(default_factory=list)
    userTask: str = ""
    priorTools: list[str] = Field(default_factory=list)
    enableE4Probe: bool = True
