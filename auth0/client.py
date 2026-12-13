import gzip
import logging
import pathlib
import time
from typing import Iterator, Literal, Optional, Type, TypeVar

import httpx2
from fastapi import Depends
from httpx2 import HTTPStatusError
from pydantic import BaseModel, EmailStr, Field, HttpUrl, model_validator

from auth.management import get_management_token
from config import Settings, get_settings
from schemas.biocommons import (
    Auth0UserData,
    BiocommonsAppMetadataUpdate,
    BiocommonsPassword,
    BiocommonsRegisterData,
    BiocommonsUserMetadata,
)

logger = logging.getLogger("uvicorn.error")


class Auth0Connection(BaseModel):
    name: str
    display_name: str | None = None
    options: dict = Field(default_factory=dict)
    id: str
    strategy: str
    realms: list[str]
    is_domain_connection: bool
    show_as_button: bool | None = None
    metadata: dict[str, str] | None = None
    authentication: dict[str, bool]
    connected_accounts: dict[str, bool]
    cross_app_access_requesting_app: dict[str, bool] | None = None
    cross_app_access_resource_app: dict[str, str] | None = None


class ConnectionsWithCheckpoint(BaseModel):
    connections: list[Auth0Connection]
    next: str | None = None


class RoleData(BaseModel):
    """
    Data returned by Auth0 API for a role.
    """
    id: str
    name: str
    description: str


class RolesWithTotals(BaseModel):
    """
    Response from Auth0 roles API when include_totals is True.

    :var start: 0-based page number
    :var limit: number of items per page
    :var total: total number of items
    """
    roles: list[RoleData]
    start: int
    limit: int
    total: int


class UsersWithTotals(BaseModel):
    """
    Response from Auth0 users API when include_totals is True.

    :var start: index of the first item
    :var limit: number of items per page
    :var total: total number of items
    """
    users: list[Auth0UserData]
    start: int
    limit: int
    total: int


class RoleUserData(BaseModel):
    """
    Minimal payload returned by the Auth0 role users endpoint.
    """

    user_id: str
    email: EmailStr | None = None
    name: str | None = None
    nickname: str | None = None
    picture: HttpUrl | None = None

    model_config = {"extra": "ignore"}


class RoleUsersWithTotals(BaseModel):
    """
    Response wrapper for role users when include_totals is True.
    """

    users: list[RoleUserData]
    start: int
    limit: int
    total: int


class RoleUsersWithCheckpoint(BaseModel):
    users: list[RoleUserData]
    next: str | None = None


class EmailVerificationResponse(BaseModel):
    status: str
    type: str
    created_at: Optional[str] = None
    id: str


class IdentityData(BaseModel):
    user_id: str
    provider: str


class LinkIdentityRequest(BaseModel):
    """
    POST data sent when linking identities.

    Note: user_id is the secondary ID here. Primary ID goes in the
    URL
    """
    provider: str
    connection_id: str | None = None
    user_id: str


class EmailVerificationRequest(BaseModel):
    user_id: str
    client_id: Optional[str] = None
    identity: Optional[IdentityData] = None
    organization_id: Optional[str] = None


class UpdateUserData(BaseModel):
    """
    Data sent to PATCH /api/v2/users/{user_id} to update user data.
    Only include the fields you want to update.
    """
    _connection_required_fields = ["email", "email_verified", "password", "username"]
    # NOTE: app_metadata will be merged instead of replaced when updating
    app_metadata: Optional[BiocommonsAppMetadataUpdate] = None
    user_metadata: BiocommonsUserMetadata | None = None
    blocked: Optional[bool] = None
    email: Optional[EmailStr] = None
    email_verified: Optional[bool] = None
    verify_email: Optional[bool] = None
    name: Optional[str] = None
    family_name: Optional[str] = None
    given_name: Optional[str] = None
    nickname: Optional[str] = None
    password: Optional[BiocommonsPassword] = None
    picture: Optional[HttpUrl] = None
    username: Optional[str] = None
    connection: Optional[str] = None

    @model_validator(mode="after")
    def validate_connection_required(self):
        needs_connection = any(getattr(self, field) is not None
                               for field in self._connection_required_fields)
        if needs_connection and self.connection is None:
            raise ValueError("Must provide connection when updating any of the connection-related fields.")
        return self


class JobStatus(BaseModel):
    id: str
    status: str
    type: str
    created_at: str | None = None
    location: str | None = None
    connection_id: str | None = None
    percentage_done: int | None = None
    time_left_seconds: int | None = None
    format: str | None = None
    status_details: str | None = None
    summary: dict | None = None


class Auth0Client:
    """
    Implements the Auth0 management API.
    """

    def __init__(self, domain: str, management_token: str):
        self.domain = domain
        self.api_base = f"https://{domain}/api/v2"
        self.management_token = management_token
        self._client = httpx2.Client(headers={"Authorization": f"Bearer {management_token}"})

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "Auth0Client":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    T = TypeVar('T', bound=BaseModel)

    @staticmethod
    def _convert_list(resp: httpx2.Response, model: Type[T]) -> list[T]:
        """Convert a list of data to the given pydantic model."""
        return [model(**item) for item in resp.json()]

    @staticmethod
    def _convert_users(resp: httpx2.Response):
        return Auth0Client._convert_list(resp, Auth0UserData)

    @staticmethod
    def _convert_roles(resp: httpx2.Response):
        return Auth0Client._convert_list(resp, RoleData)

    def get_users(self, page: Optional[int] = None, per_page: Optional[int] = None, include_totals: Optional[bool] = None,  q: Optional[str] = None) -> list[Auth0UserData] | UsersWithTotals:
        params = {}
        if page is not None:
            # Convert from 1-based pagination to 0-based.
            page = page - 1
            params["page"] = page
        if per_page is not None:
            params["per_page"] = per_page
        if include_totals is not None:
            params["include_totals"] = include_totals
        if q is not None:
            params["q"] = q
            params["search_engine"] = "v3"
        url = f"{self.api_base}/users"
        resp = self._client.get(url, params=params)
        resp.raise_for_status()
        if include_totals:
            return UsersWithTotals(**resp.json())
        return self._convert_users(resp)

    def get_user(self, user_id: str) -> Auth0UserData:
        url = f"{self.api_base}/users/{user_id}"
        resp = self._client.get(url)
        resp.raise_for_status()
        return Auth0UserData(**resp.json())

    def create_user(self, user: BiocommonsRegisterData, verify_email: bool = True) -> Auth0UserData:
        url = f"{self.api_base}/users"
        # Exclude None values to avoid validation errors.
        user_data = user.model_dump(mode="json", exclude_none=True)
        resp = self._client.post(url, json={**user_data, "verify_email": verify_email})
        resp.raise_for_status()
        return Auth0UserData(**resp.json())

    def update_user(self, user_id: str, update_data: UpdateUserData) -> Auth0UserData:
        """
        Send a PATCH request to the /users/{user_id} endpoint to update the included fields.
        """
        url = f"{self.api_base}/users/{user_id}"
        # Make sure we exclude None to not update fields with null values.
        data = update_data.model_dump(mode="json", exclude_none=True)
        try:
            resp = self._client.patch(url, json=data)
            resp.raise_for_status()
        except HTTPStatusError as exc:
            raise ValueError(f"Failed to update user {user_id}: {exc.response.json()}") from exc
        return Auth0UserData(**resp.json())

    def start_user_export(
        self,
        format: str = "csv",
        fields: Optional[list[dict]] = None,
        connection_id: str | None = None,
    ) -> str:
        """
        Start a user export job, return the job ID.
        """
        url = f"{self.api_base}/jobs/users-exports"
        if fields is None:
            fields = [
                {"name": "user_id"},
                {"name": "email"},
                {"name": "username"}
            ]
        payload = {"format": format, "fields": fields}
        if connection_id is not None:
            payload["connection_id"] = connection_id
        resp = self._client.post(url, json=payload)
        resp.raise_for_status()
        return resp.json()["id"]

    def get_job_status(self, job_id: str) -> JobStatus:
        url = f"{self.api_base}/jobs/{job_id}"
        resp = self._client.get(url)
        resp.raise_for_status()
        return JobStatus(**resp.json())

    def export_and_download_users(
        self,
        download_path: pathlib.Path,
        fields: Optional[list[dict]] = None,
        format: Literal["csv", "json"] = "csv",
        timeout: int = 300,
        connection_id: str | None = None,
    ):
        """
        Export Auth0 users and download the generated file.

        NOTE: the Auth0 export has some quirks, e.g. string fields are preceded by '.
        """
        job_id = self.start_user_export(
            format=format,
            fields=fields,
            connection_id=connection_id,
        )

        location = None
        start_time = time.time()
        while True:
            current_time = time.time()
            elapsed_time = current_time - start_time
            if elapsed_time > timeout:
                raise TimeoutError(f"User export job {job_id} timed out after {timeout} seconds.")
            time.sleep(1)
            job_status = self.get_job_status(job_id)
            if job_status.status == "completed":
                location = job_status.location
                break
            elif job_status.status == "failed":
                raise RuntimeError(f"User export job {job_id} failed: {job_status.status_details}")
            elif job_status.status == "cancelled":
                raise RuntimeError(f"User export job {job_id} was cancelled.")
            elif job_status.status == "waiting":
                logger.info(f"User export job {job_id} is waiting to start. Retrying in 1 second...")

        if location is None:
            raise RuntimeError(f"User export job {job_id} failed to return location.")

        logger.info(f"User export job {job_id} completed successfully. Downloading from {location}...")
        # Don't use client for this, we don't want the auth header here
        download = httpx2.get(location)
        download.raise_for_status()

        content = download.content
        # Check for GZIP magic number
        if content.startswith(b"\x1f\x8b"):
            content = gzip.decompress(content)
            csv_data = content.decode("utf-8")
        else:
            csv_data = download.text

        download_path.write_text(csv_data, encoding="utf-8")
        return download_path

    def check_user_password(self, email: str, password: str, settings: Settings) -> bool:
        """
        Verify a user's password by using the password-realm grant type.

        Auth0 expects the identifier in a form field named `username`,
        even when authenticating with an email address.
        """
        url = f"https://{settings.auth0_domain}/oauth/token"
        data = {
            "grant_type": "http://auth0.com/oauth/grant-type/password-realm",
            "username": email,
            "password": password,
            "audience": f"https://{settings.auth0_domain}/api/v2/",
            "client_id": settings.auth0_management_id,
            "client_secret": settings.auth0_management_secret,
            "realm": settings.auth0_db_connection,
            "scope": "openid",
        }
        # We don't want the management token here so not using self._client
        resp = httpx2.post(url, data=data)
        if resp.status_code in {400, 403}:
            error = resp.json().get("error")
            if error == "invalid_grant":
                return False
        resp.raise_for_status()
        return True

    def delete_user(self, user_id: str) -> None:
        """
        Permanently delete a user from Auth0.
        """
        url = f"{self.api_base}/users/{user_id}"
        resp = self._client.delete(url)
        resp.raise_for_status()

    def delete_user_refresh_tokens(self, user_id: str) -> bool:
        """
        Delete all refresh tokens for a user.
        """
        url = f"{self.api_base}/users/{user_id}/refresh-tokens"
        resp = self._client.delete(url)
        resp.raise_for_status()
        return True

    def add_roles_to_user(self, user_id: str, role_id: str | list[str]) -> bool:
        """
        Add one or more roles to a user. The role(s) must already exist.
        """
        url = f"{self.api_base}/users/{user_id}/roles"
        if isinstance(role_id, str):
            role_id = [role_id]
        resp = self._client.post(url, json={"roles": role_id})
        resp.raise_for_status()
        return True

    def remove_roles_from_user(self, user_id: str, role_id: str | list[str]):
        """
        Remove one or more roles from a user.
        """
        url = f"{self.api_base}/users/{user_id}/roles"
        if isinstance(role_id, str):
            role_id = [role_id]
        # httpx2.Client.delete() no longer accepts json payloads (0.28+), so use request()
        resp = self._client.request("DELETE", url, json={"roles": role_id})
        resp.raise_for_status()
        return True

    def search_users_by_email(self, email: str, connection: str | None = None) -> list[Auth0UserData]:
        """
        Search users by email, optionally filtering by connection name.
        """
        url = f"{self.api_base}/users-by-email"
        resp = self._client.get(url, params={"email": email})
        resp.raise_for_status()
        users = self._convert_users(resp)
        if connection is not None:
            filtered_users = []
            for user in users:
                in_connection = any(ident.connection == connection for ident in user.identities)
                if in_connection:
                    filtered_users.append(user)
            return filtered_users
        else:
            return users

    def _search_users(self, query: str, page: Optional[int] = None, per_page: Optional[int] = None) -> list[Auth0UserData]:
        params = {"q": query, "search_engine": "v3"}
        if page is not None:
            # Convert from 1-based pagination to 0-based.
            page = page - 1
            params["page"] = page
        if per_page is not None:
            params["per_page"] = per_page
        url = f"{self.api_base}/users"
        # TODO: set primary_order=false for faster search?
        #   https://auth0.com/docs/manage-users/user-search/user-search-best-practices
        resp = self._client.get(
            url,
            params={
                "q": query,
                "search_engine": "v3",
                "page": page,
                "per_page": per_page
            }
        )
        return self._convert_users(resp)

    def get_connections(self) -> list[Auth0Connection]:
        url = f"{self.api_base}/connections"
        resp = self._client.get(url, params={"take": 10})
        resp.raise_for_status()
        converted = ConnectionsWithCheckpoint(**resp.json())
        if converted.next is not None:
            logger.warning("More connections than expected - not all will be returned")
        return converted.connections

    def get_connection_by_name(self, name: str) -> Auth0Connection | None:
        # Filter server-side rather than paginating get_connections(), which caps at 10.
        url = f"{self.api_base}/connections"
        resp = self._client.get(url, params={"name": name})
        resp.raise_for_status()
        connections = self._convert_list(resp, Auth0Connection)
        # Ensure an exact match
        if connections:
            for connection in connections:
                if connection.name == name:
                    return connection
        return None

    def get_roles(self,
                  name_filter: Optional[str] = None,
                  include_totals: Optional[bool] = None,
                  page: Optional[int] = None,
                  per_page: Optional[int] = None) -> list[RoleData] | RolesWithTotals:
        params = {}
        if name_filter is not None:
            params["name_filter"] = name_filter
        if include_totals is not None:
            params["include_totals"] = include_totals
        if page is not None:
            params["page"] = page
        if per_page is not None:
            params["per_page"] = per_page
        url = f"{self.api_base}/roles"
        resp = self._client.get(url, params=params)
        resp.raise_for_status()
        if include_totals:
            return RolesWithTotals(**resp.json())
        else:
            return self._convert_roles(resp)

    def get_all_roles(self) -> list[RoleData]:
        """
        Iterate through pages to get all roles.
        """
        page = 0
        per_page = 100
        roles = []
        while True:
            page_roles: RolesWithTotals = self.get_roles(page=page, per_page=per_page, include_totals=True)
            roles.extend(page_roles.roles)
            if len(roles) >= page_roles.total:
                break
            page += 1
        return roles

    def get_role_by_name(self, name: str) -> RoleData:
        """
        Get a role by name.
        Raises ValueError if not found, or multiple roles are found.
        """
        roles: list[RoleData] = self.get_roles(name_filter=name)
        if len(roles) == 0:
            raise ValueError(f"Role with name {name} not found.")
        elif len(roles) > 1:
            raise ValueError(f"{len(roles)} duplicate roles with name {name} were found.")
        return roles[0]

    def get_role_by_id(self, role_id: str) -> RoleData:
        url = f"{self.api_base}/roles/{role_id}"
        resp = self._client.get(url)
        resp.raise_for_status()
        return RoleData(**resp.json())

    def get_role_users(self,
                       role_id: str,
                       page: Optional[int] = None,
                       per_page: Optional[int] = None,
                       include_totals: Optional[bool] = False,
                       take: Optional[int] = None,
                       checkpoint: Optional[str] = None) -> list[RoleUserData] | RoleUsersWithTotals | RoleUsersWithCheckpoint:
        url = f"{self.api_base}/roles/{role_id}/users"
        params = {}
        if page is not None:
            params["page"] = page
        if per_page is not None:
            params["per_page"] = per_page
        if include_totals is not None:
            params["include_totals"] = include_totals
        if take is not None:
            params["take"] = take
        if checkpoint is not None:
            params["from"] = checkpoint
        resp = self._client.get(url, params=params or None)
        resp.raise_for_status()
        if include_totals:
            return RoleUsersWithTotals(**resp.json())
        if take is not None:
            return RoleUsersWithCheckpoint(**resp.json())
        return [RoleUserData(**raw) for raw in resp.json()]

    def get_all_role_users(self, role_id: str) -> list[RoleUserData]:
        users = []
        for chunk in self.get_all_role_users_generator(role_id):
            users.extend(chunk)
        return users

    def get_all_role_users_generator(self, role_id: str) -> Iterator[list[RoleUserData]]:
        take = 100
        checkpoint: str | None = None
        last_api_call_time: float | None = None

        while True:
            if last_api_call_time is not None:
                elapsed = time.monotonic() - last_api_call_time
                if elapsed < 0.5:
                    time.sleep(0.5 - elapsed)

            last_api_call_time = time.monotonic()
            page_users: RoleUsersWithCheckpoint = self.get_role_users(
                role_id,
                take=take,
                checkpoint=checkpoint,
            )
            yield page_users.users

            if page_users.next is None:
                break

            checkpoint = page_users.next

    def create_role(self, name: str, description: str) -> RoleData:
        url = f"{self.api_base}/roles"
        resp = self._client.post(url, json={"name": name, "description": description})
        resp.raise_for_status()
        return RoleData(**resp.json())

    def get_or_create_role(self, name: str, description: str) -> RoleData:
        try:
            role = self.get_role_by_name(name)
        except ValueError:
            role = self.create_role(name, description)
        return role

    def resend_verification_email(self, user_id: str) -> EmailVerificationResponse:
        url = f"{self.api_base}/jobs/verification-email"
        request_body = EmailVerificationRequest(user_id=user_id)
        resp = self._client.post(url, json=request_body.model_dump(mode="json", exclude_none=True))
        resp.raise_for_status()
        return EmailVerificationResponse(**resp.json())

    def trigger_password_change(self, user_email: str, client_id: str, settings: Settings) -> bool:
        # NOTE: Authentication API, not management API
        url = f"https://{self.domain}/dbconnections/change_password"
        # Don't use _client here, since it's not a management API endpoint
        resp = httpx2.post(
            url,
            json={"email": user_email,
                  "client_id": client_id,
                  "connection": settings.auth0_db_connection,}
        )
        resp.raise_for_status()
        return True

    def link_identity(self, primary_user_id: str, secondary_user_id: str, secondary_provider: str,
                      secondary_connection_name: str) -> bool:
        """
        Link an identity to a primary account.

        secondary_provider is the identity's strategy (e.g. "samlp"), secondary_connection_name
        is the connection's name (e.g. "AAF") - these can differ, so both are needed.
        """
        url = f"{self.api_base}/users/{primary_user_id}/identities"
        secondary_connection = self.get_connection_by_name(secondary_connection_name)
        if secondary_connection is None:
            raise ValueError(f"Could not find Auth0 connection named {secondary_connection_name!r}")
        payload = LinkIdentityRequest(
            provider=secondary_provider,
            connection_id=secondary_connection.id,
            user_id=secondary_user_id,
        )
        try:
            resp = self._client.post(url, json=payload.model_dump(mode="json", exclude_none=True))
            resp.raise_for_status()
        except HTTPStatusError as exc:
            raise ValueError(f"Failed to link identity for user {primary_user_id}: {exc.response.json()}") from exc
        return True


def get_auth0_client(settings: Settings = Depends(get_settings),
                     management_token: str = Depends(get_management_token)):
    client = Auth0Client(settings.auth0_domain, management_token=management_token)
    try:
        yield client
    finally:
        client.close()
