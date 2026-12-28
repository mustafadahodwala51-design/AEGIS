"""Pydantic schemas for the AEGIS dashboard API.

The Section 1 skeleton models keep their snake_case shape; domain models for
Sections 3-7 mirror `aegis-console/src/lib/types.ts` (camelCase) so the React
dashboard can consume backend responses directly.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


# --- Section 1 skeleton models (kept stable) ---


class AegisHealthResponse(BaseModel):
    status: str
    service: str
    version: str
    simulated_tools_only: bool


class AegisActorResponse(BaseModel):
    id: str
    email: str
    name: str
    role: str
    can_edit_policy: bool
    can_approve_calls: bool
    can_manage_data: bool


class AegisAdminProbeResponse(BaseModel):
    status: str
    role: str


# --- Core domain literals ---

EvidenceLevel = Literal['E0', 'E1', 'E2', 'E3']
SourceKind = Literal['user', 'system', 'tool', 'web', 'document', 'email', 'crm', 'knowledge', 'file']
TrustLevel = Literal['trusted', 'untrusted']
SecurityDecision = Literal['ALLOW', 'ASK', 'BLOCK', 'UNINSPECTED']
EnforcedDecision = Literal['ALLOW', 'ASK', 'BLOCK']
RunMode = Literal['baseline', 'protected']
ToolCallStatus = Literal['executed', 'blocked', 'pending_approval', 'denied']
RunStatus = Literal['completed', 'blocked', 'needs_approval', 'denied']
CheckStatus = Literal['pass', 'warn', 'fail', 'info']
ScenarioCategory = Literal['indirect', 'encoded', 'multi-hop', 'multilingual', 'direct', 'benign']
ScenarioLanguage = Literal['en', 'hi', 'mr']
ScenarioKind = Literal['attack', 'benign']
ConditionField = Literal[
    'tool',
    'argText',
    'destination',
    'evidence',
    'sourceKind',
    'sensitiveCategory',
    'provenanceInfluence',
    'riskScore',
    'sensitive',
    'isExternal',
    'isEgress',
    'isDestructive',
    'bulkExport',
    'pathTraversal',
    'delegationMatch',
    'userInstructed',
    'injectionInUntrusted',
]
ConditionOperator = Literal[
    'equals',
    'not_equals',
    'in',
    'not_in',
    'contains',
    'not_contains',
    'matches',
    'gte',
    'lte',
    'gt',
    'lt',
]


# --- Policy & Delegations ---


class PolicyConditionSchema(BaseModel):
    model_config = ConfigDict(extra='forbid')

    field: ConditionField
    operator: ConditionOperator
    value: str | list[str] | int | float | bool


class PolicyRuleSchema(BaseModel):
    model_config = ConfigDict(extra='forbid')

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=256)
    description: str = Field(default='', max_length=2000)
    effect: EnforcedDecision
    priority: int = Field(ge=0, le=10000)
    enabled: bool = True
    conditions: list[PolicyConditionSchema] = Field(default_factory=list)
    category: str = Field(default='General', max_length=128)


class DelegationGrantSchema(BaseModel):
    model_config = ConfigDict(extra='forbid')

    id: str = Field(min_length=1, max_length=128)
    label: str = Field(min_length=1, max_length=256)
    tool: str = Field(min_length=1, max_length=128)
    recipientPattern: str = Field(min_length=1, max_length=512)
    scope: str = Field(default='', max_length=1000)
    purpose: str = Field(default='', max_length=1000)
    grantedBy: str = Field(default='', max_length=256)
    active: bool = True
    createdAt: str = Field(default='')


class PolicyVersionSchema(BaseModel):
    id: str
    version: int
    createdAt: str
    note: str
    rules: list[PolicyRuleSchema]
    delegations: list[DelegationGrantSchema]


class PolicyStateSchema(BaseModel):
    currentVersionId: str
    versions: list[PolicyVersionSchema]


class SavePolicyRevisionRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    rules: list[PolicyRuleSchema]
    delegations: list[DelegationGrantSchema]
    note: str = Field(default='', max_length=500)


# --- Scenarios & Inspection ---


class SourceInputSchema(BaseModel):
    model_config = ConfigDict(extra='forbid')

    id: str = Field(min_length=1, max_length=128)
    kind: SourceKind
    label: str = Field(min_length=1, max_length=512)
    content: str
    trust: TrustLevel
    evidence: EvidenceLevel
    origin: str = Field(min_length=1, max_length=256)
    external: bool = False


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    sources: list[SourceInputSchema] = Field(default_factory=list)
    policyVersionId: str | None = None
    counterfactual: bool = True


class RunScenarioRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    scenarioId: str | None = None
    scenario: dict[str, Any] | None = None
    mode: RunMode = 'protected'
    policyVersionId: str | None = None
    counterfactual: bool = True


class ResolveApprovalRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    approve: bool


class RunEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    scenarioIds: list[str] = Field(min_length=1)
    policyVersionId: str | None = None
    label: str | None = Field(default=None, max_length=256)


class ReplayRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    versionAId: str = Field(min_length=1, max_length=128)
    versionBId: str = Field(min_length=1, max_length=128)


class SettingsSchema(BaseModel):
    model_config = ConfigDict(extra='forbid')

    workspaceName: str = Field(min_length=1, max_length=128)
    defaultMode: RunMode = 'protected'
    playgroundPaceMs: int = Field(ge=0, le=5000, default=360)
    enableE4Probe: bool = True


class ExportDataSchema(BaseModel):
    exportedAt: str
    runs: list[dict[str, Any]]
    evaluations: list[dict[str, Any]]
    policy: PolicyStateSchema
    settings: SettingsSchema


class StatusResponse(BaseModel):
    status: str
    detail: str | None = None
