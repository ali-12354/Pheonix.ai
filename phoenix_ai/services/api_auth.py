from __future__ import annotations

from dataclasses import dataclass

from flask import Request, request

from ..models import ApiKey
from .auth import compare_api_key


@dataclass(frozen=True)
class ApiIdentity:
    api_key: ApiKey

    @property
    def user_id(self) -> int:
        return self.api_key.user_id


def get_bearer_token(req: Request | None = None) -> str | None:
    active_request = req or request
    authorization = active_request.headers.get("Authorization", "")
    if not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    return token or None


def authenticate_api_key(token: str | None) -> ApiIdentity | None:
    if not token:
        return None

    for api_key in ApiKey.query.filter_by(revoked=False).all():
        if compare_api_key(token, api_key.key_hash):
            return ApiIdentity(api_key=api_key)
    return None
