"""FastAPI authentication and role dependencies for /api/v1/aegis.

Reuses Open WebUI's `get_current_user` (JWT bearer, session cookie, API key,
or tunnel). Authenticated users lacking the required role receive 403 Forbidden
rather than upstream's 401.
"""

from fastapi import Depends, HTTPException, status
from open_webui.constants import ERROR_MESSAGES
from open_webui.models.users import UserModel
from open_webui.utils.auth import VERIFIED_USER_ROLES, get_current_user


def get_aegis_user(user: UserModel = Depends(get_current_user)) -> UserModel:
    if user.archived_at or user.role not in VERIFIED_USER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=ERROR_MESSAGES.ACCESS_PROHIBITED,
        )
    return user


def get_aegis_admin_user(user: UserModel = Depends(get_current_user)) -> UserModel:
    if user.archived_at or user.role != 'admin':
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=ERROR_MESSAGES.ACCESS_PROHIBITED,
        )
    return user
