"""Health and actor-capability workflows."""

from open_webui.aegis.schemas import AegisActorResponse, AegisHealthResponse

AEGIS_VERSION = '0.1.0'


def get_health_status() -> AegisHealthResponse:
    return AegisHealthResponse(
        status='ok',
        service='aegis',
        version=AEGIS_VERSION,
        simulated_tools_only=True,
    )


def get_actor_capabilities(*, user_id: str, email: str, name: str, role: str) -> AegisActorResponse:
    is_admin = role == 'admin'
    return AegisActorResponse(
        id=user_id,
        email=email,
        name=name,
        role=role,
        can_edit_policy=is_admin,
        can_approve_calls=is_admin,
        can_manage_data=is_admin,
    )
