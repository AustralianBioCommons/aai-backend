import hashlib
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qs

import pytest
import respx
from fastapi import HTTPException
from httpx2 import HTTPStatusError, Request, Response
from sqlmodel import Session, select

from db.models import (
    BiocommonsUser,
    BiocommonsUserHistory,
    EmailChangeOtp,
    EmailNotification,
    GroupMembership,
    GroupMembershipHistory,
)
from db.types import (
    ApprovalStatusEnum,
    EmailStatusEnum,
    GroupEnum,
    PlatformEnum,
)
from routers.user import get_user_data, update_user_metadata
from schemas.biocommons import (
    Auth0Identity,
    Auth0ReadAppMetadata,
    BiocommonsAppMetadata,
)
from tests.datagen import (
    AccessTokenPayloadFactory,
    Auth0UserDataFactory,
    RoleUserDataFactory,
    SessionUserFactory,
    UserInfoFactory,
)
from tests.db.datagen import (
    Auth0RoleFactory,
    BiocommonsGroupFactory,
    BiocommonsUserFactory,
    GroupMembershipFactory,
    PlatformFactory,
    PlatformMembershipFactory,
)


# --- Test Fixtures ---
@pytest.fixture
def mock_auth_token(mocker):
    """Fixture to mock authentication token"""
    token = AccessTokenPayloadFactory.build(
        sub="auth0|123456789",
        biocommons_roles=["acdc/indexd_admin"],
    )
    mocker.patch("auth.validator.verify_jwt", new=AsyncMock(return_value=token))
    mocker.patch("auth.user_permissions.verify_jwt", new=AsyncMock(return_value=token))
    mocker.patch("auth.management.get_management_token", return_value="mock_token")
    return token


@pytest.fixture
def mock_verify_action_token(mocker):
    mocked = mocker.patch("routers.user.verify_action_token")
    return mocked


@pytest.fixture
def auth_headers():
    """Fixture to provide auth headers"""
    return {"Authorization": "Bearer valid_token"}


@pytest.fixture
def mock_user_data():
    """Fixture to provide mock user data"""
    return Auth0UserDataFactory.build(
        app_metadata=BiocommonsAppMetadata(registration_from="biocommons"),
)


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize(
    "status_code, expect_error",
    [
        (200, False),
        (500, True),
    ],
    ids=["success", "auth0-error"],
)
async def test_get_user_data_handles_responses(mocker, mock_settings, status_code, expect_error):
    user = SessionUserFactory.build(
        access_token=AccessTokenPayloadFactory.build(sub="auth0|123")
    )
    expected = Auth0UserDataFactory.build()
    mocker.patch("routers.user.get_management_token", return_value="token")
    if status_code == 200:
        response = Response(status_code, json=expected.model_dump(mode="json"))
    else:
        response = Response(status_code, text="boom")

    route = respx.get(
        f"https://mock-domain/api/v2/users/{user.access_token.sub}"
    ).mock(return_value=response)

    if expect_error:
        with pytest.raises(HTTPException) as exc:
            await get_user_data(user, mock_settings)
        assert exc.value.status_code == 403
        assert exc.value.detail == "Failed to fetch user data"
    else:
        result = await get_user_data(user, mock_settings)
        assert result == expected

    assert route.called


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize(
    "status_code, expect_error",
    [
        (200, False),
        (500, True),
    ],
    ids=["success", "auth0-error"],
)
async def test_update_user_metadata_handles_responses(mocker, mock_settings, status_code, expect_error):
    metadata = {"foo": "bar"}
    mocker.patch("routers.user.get_settings", return_value=mock_settings)
    if status_code == 200:
        response = Response(status_code, json={"ok": True})
    else:
        response = Response(status_code, text="fail")

    route = respx.patch(
        "https://mock-domain/api/v2/users/auth0|123"
    ).mock(return_value=response)

    if expect_error:
        with pytest.raises(HTTPException) as exc:
            await update_user_metadata("auth0|123", "token", metadata)
        assert exc.value.status_code == 403
        assert exc.value.detail == "Failed to update user metadata"
    else:
        result = await update_user_metadata("auth0|123", "token", metadata)
        assert result == {"ok": True}

    assert route.called


# --- Authentication Tests (GET) ---
@pytest.mark.parametrize(
    "endpoint",
    [
        "/me/is-general-admin",
        "/me/platforms",
        "/me/platforms/approved",
        "/me/platforms/pending",
        "/me/groups",
        "/me/groups/approved",
        "/me/groups/pending",
        "/me/all/pending",
        "/me/profile/email/check-availability?email=new@example.com",
    ],
)
def test_endpoints_require_auth(endpoint, test_client):
    """Test that all endpoints require authentication"""
    response = test_client.get(endpoint)
    assert response.status_code == 401
    assert response.json() == {"detail": "Not authenticated"}


def test_check_is_admin_with_admin_role(test_client, mock_settings, mocker, test_db_session):
    """Test that admin check returns True for users with admin role"""
    from tests.datagen import SessionUserFactory

    admin_token = AccessTokenPayloadFactory.build(
        biocommons_roles=["Admin"]
    )
    admin_user = SessionUserFactory.build(access_token=admin_token)

    mocker.patch("auth.user_permissions.verify_jwt", new=AsyncMock(return_value=admin_token))
    mocker.patch("auth.user_permissions.get_session_user", new=AsyncMock(return_value=admin_user))

    response = test_client.get(
        "/me/is-general-admin",
        headers={"Authorization": "Bearer valid_token"}
    )

    assert response.status_code == 200
    is_admin = response.json()
    assert is_admin


def test_check_is_admin_with_non_admin_role(test_client, mock_settings, mocker, test_db_session):
    """Test that admin check returns False for users without admin role"""
    from tests.datagen import SessionUserFactory

    user_token = AccessTokenPayloadFactory.build(
        biocommons_roles=["User"]
    )
    user = SessionUserFactory.build(access_token=user_token)

    mocker.patch("auth.user_permissions.verify_jwt", new=AsyncMock(return_value=user_token))
    mocker.patch("auth.user_permissions.get_session_user", new=AsyncMock(return_value=user))

    response = test_client.get(
        "/me/is-general-admin",
        headers={"Authorization": "Bearer valid_token"}
    )

    assert response.status_code == 200
    is_admin = response.json()
    assert not is_admin


def test_check_is_admin_without_authentication(test_client):
    """Test that admin check requires authentication"""
    response = test_client.get("/me/is-general-admin")
    assert response.status_code == 401


def _act_as_user(mocker, db_user, roles: list[str] = None):
    """
    Set up mocks so that the test client authenticates as the given user
    """
    access_token = AccessTokenPayloadFactory.build(sub=db_user.id, biocommons_roles=roles or [])
    auth0_user = SessionUserFactory.build(access_token=access_token)
    mocker.patch("auth.user_permissions.verify_jwt", new=AsyncMock(return_value=access_token))
    mocker.patch("routers.user.get_session_user", new=AsyncMock(return_value=auth0_user))
    return auth0_user


def test_get_profile_returns_user_profile(test_client, test_db_session, mocker, persistent_factories):
    """Ensure the profile endpoint combines Auth0 data with DB memberships."""
    auth0_data = UserInfoFactory.build(
        sub="auth0|profile-user",
        email="profile.user@example.com",
        name="Profile User",
    )
    db_user = BiocommonsUserFactory.create_sync(
        id=auth0_data.sub,
        email=auth0_data.email,
        username="profile_user",
        platform_memberships=[],
        group_memberships=[],
    )

    galaxy_platform = PlatformFactory.create_sync(
        id=PlatformEnum.GALAXY,
        name="Galaxy Australia",
    )
    sbp_platform = PlatformFactory.create_sync(
        id=PlatformEnum.SBP,
        name="Sydney BioPlatforms",
    )
    tsi_group = BiocommonsGroupFactory.create_sync(
        group_id="biocommons/group/tsi",
        name="Threatened Species Initiative",
        short_name="TSI",
    )
    other_group = BiocommonsGroupFactory.create_sync(
        group_id="biocommons/group/other_group",
        name="Research Group",
        short_name="RG",
    )

    PlatformMembershipFactory.create_sync(
        user=db_user,
        platform=galaxy_platform,
        platform_id=galaxy_platform.id,
        approval_status=ApprovalStatusEnum.APPROVED,
    )
    PlatformMembershipFactory.create_sync(
        user=db_user,
        platform=sbp_platform,
        platform_id=sbp_platform.id,
        approval_status=ApprovalStatusEnum.PENDING,
    )
    GroupMembershipFactory.create_sync(
        user=db_user,
        group=tsi_group,
        group_id=tsi_group.group_id,
        approval_status=ApprovalStatusEnum.APPROVED,
    )
    GroupMembershipFactory.create_sync(
        user=db_user,
        group=other_group,
        group_id=other_group.group_id,
        approval_status=ApprovalStatusEnum.PENDING,
    )
    test_db_session.flush()
    test_db_session.refresh(db_user)

    _act_as_user(mocker, db_user)

    with respx.mock:
        auth0_route = respx.get("https://mock-domain/userinfo").mock(
            return_value=Response(200, json=auth0_data.model_dump(mode="json"))
        )
        response = test_client.get("/me/profile", headers={"Authorization": "Bearer valid_token"})
        assert response.status_code == 200
        data = response.json()

        assert data["user_id"] == auth0_data.sub
        assert data["name"] == auth0_data.name
        assert data["email"] == db_user.email
        assert data["username"] == db_user.username

        platform_map = {item["platform_id"]: item for item in data["platform_memberships"]}
        assert platform_map[PlatformEnum.GALAXY]["platform_name"] == galaxy_platform.name
        assert platform_map[PlatformEnum.GALAXY]["approval_status"] == ApprovalStatusEnum.APPROVED.value
        assert platform_map[PlatformEnum.SBP]["platform_name"] == sbp_platform.name
        assert platform_map[PlatformEnum.SBP]["approval_status"] == ApprovalStatusEnum.PENDING.value

        group_map = {item["group_id"]: item for item in data["group_memberships"]}
        assert group_map[tsi_group.group_id]["group_name"] == tsi_group.name
        assert group_map[tsi_group.group_id]["group_short_name"] == tsi_group.short_name
        assert group_map[tsi_group.group_id]["approval_status"] == ApprovalStatusEnum.APPROVED.value
        assert group_map[other_group.group_id]["group_name"] == other_group.name
        assert group_map[other_group.group_id]["group_short_name"] == other_group.short_name
        assert group_map[other_group.group_id]["approval_status"] == ApprovalStatusEnum.PENDING.value
        assert auth0_route.called


def test_get_platforms(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of platforms"""
    user = BiocommonsUserFactory.create_sync()
    PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.GALAXY, approval_status=ApprovalStatusEnum.APPROVED)
    PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.BPA_DATA_PORTAL, approval_status=ApprovalStatusEnum.PENDING)
    test_db_session.flush()
    _act_as_user(mocker, user)
    response = test_client.get("/me/platforms", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 2
    ids = [platform["platform_id"] for platform in data]
    assert PlatformEnum.GALAXY in ids
    assert PlatformEnum.BPA_DATA_PORTAL in ids


def test_get_approved_platforms(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of approved platforms"""
    user = BiocommonsUserFactory.create_sync()
    PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.GALAXY, approval_status=ApprovalStatusEnum.APPROVED)
    PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.BPA_DATA_PORTAL, approval_status=ApprovalStatusEnum.PENDING)
    test_db_session.flush()
    _act_as_user(mocker, user)
    response = test_client.get("/me/platforms/approved", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    ids = [platform["platform_id"] for platform in data]
    assert PlatformEnum.GALAXY in ids
    assert data[0]["approval_status"] == "approved"


def test_get_pending_platforms(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of pending platforms"""
    user = BiocommonsUserFactory.create_sync()
    PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.GALAXY, approval_status=ApprovalStatusEnum.APPROVED)
    PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.BPA_DATA_PORTAL, approval_status=ApprovalStatusEnum.PENDING)
    test_db_session.flush()
    _act_as_user(mocker, user)
    response = test_client.get("/me/platforms/pending", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    ids = [platform["platform_id"] for platform in data]
    assert PlatformEnum.BPA_DATA_PORTAL in ids
    assert data[0]["approval_status"] == "pending"


@respx.mock
def test_request_group_membership(test_client_with_email, normal_user, as_normal_user, mock_auth0_client, test_db_session, persistent_factories, mocker):
    """
    Test the full process of requesting group membership - request membership for a user
    and send approval email to the relevant admins.
    """
    test_client = test_client_with_email
    admin_role = Auth0RoleFactory.create_sync(name="biocommons/role/tsi/admin")
    group = BiocommonsGroupFactory.create_sync(group_id="biocommons/group/tsi", admin_roles=[admin_role])
    user = BiocommonsUserFactory.create_sync(group_memberships=[], id=normal_user.access_token.sub)
    # Mock an admin that has the required admin role (to send approval email to)
    admin_info = Auth0UserDataFactory.build(email="admin@example.com")
    admin_stub = RoleUserDataFactory.build(user_id=admin_info.user_id, email=admin_info.email)
    mock_auth0_client.get_all_role_users.return_value = [admin_stub]
    mock_auth0_client.get_user.return_value = admin_info
    # Request membership
    resp = test_client.post(
        "/me/groups/request",
        json={"groups": [{"group_id": group.group_id, "request_reason": "Need access for research"}]},
    )
    assert resp.status_code == 200
    results = resp.json()["results"]
    assert len(results) == 1
    assert results[0]["group_id"] == group.group_id
    assert results[0]["status"] == "pending"
    assert results[0]["message"] == f"Group membership for {group.group_id} requested successfully."
    # Check membership request is created along with history entry
    membership = GroupMembership.get_by_user_id_and_group_id(user_id=normal_user.access_token.sub, group_id=group.group_id, session=test_db_session)
    assert membership.approval_status == "pending"
    assert membership.request_reason == "Need access for research"
    assert membership.requested_at is not None
    history = GroupMembershipHistory.get_by_user_id_and_group_id(user_id=normal_user.access_token.sub, group_id=group.group_id, session=test_db_session)
    assert len(history) == 1
    assert history[0].approval_status == "pending"
    assert membership.user == user
    # Check approval email is queued for admin review, and confirmation email for requester
    queued_emails = test_db_session.exec(select(EmailNotification)).all()
    assert len(queued_emails) == 2
    assert all(e.to_address == admin_info.email for e in queued_emails)
    assert all(e.status == EmailStatusEnum.PENDING for e in queued_emails)
    subjects = {e.subject for e in queued_emails}
    assert f"{group.name} Service Bundle request" in subjects
    assert f"Your {group.name} Service Bundle request has been received" in subjects


def test_request_group_membership_checks_email_for_sbp(
    test_client,
    mock_settings,
    normal_user,
    as_normal_user,
    test_db_session,
    persistent_factories,
    mocker,
):
    mock_settings.sbp_enabled = True
    group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.SBP.value)
    BiocommonsUserFactory.create_sync(
        group_memberships=[],
        id=normal_user.access_token.sub,
        email="external@example.com"
    )
    institution_check = mocker.patch(
        "routers.user.is_australian_research_institution_email",
        new=AsyncMock(return_value=False),
    )

    resp = test_client.post(
        "/me/groups/request",
        json={"groups": [{"group_id": group.group_id, "request_reason": "Need SBP workflow access"}]},
    )

    assert resp.status_code == HTTPStatus.FORBIDDEN
    assert resp.json()["detail"] == "Only Australian research institutions can request access to SBP Workflow Execution bundle"
    institution_check.assert_awaited_once_with("external@example.com")
    membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub,
        group_id=group.group_id,
        session=test_db_session,
    )
    assert membership is None


def test_request_group_membership_blocks_sbp_when_disabled(
    test_client,
    mock_settings,
    normal_user,
    as_normal_user,
    test_db_session,
    persistent_factories,
    mocker,
):
    mock_settings.sbp_enabled = False
    group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.SBP.value)
    BiocommonsUserFactory.create_sync(
        group_memberships=[],
        id=normal_user.access_token.sub,
        email="user@biocommons.org.au",
    )
    institution_check = mocker.patch(
        "routers.user.is_australian_research_institution_email",
        new=AsyncMock(return_value=True),
    )

    resp = test_client.post(
        "/me/groups/request",
        json={"groups": [{"group_id": group.group_id, "request_reason": "Need SBP workflow access"}]},
    )

    assert resp.status_code == HTTPStatus.FORBIDDEN
    assert resp.json()["detail"] == "SBP Workflow Execution bundle is currently unavailable."
    institution_check.assert_not_awaited()
    membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub,
        group_id=group.group_id,
        session=test_db_session,
    )
    assert membership is None


@pytest.mark.asyncio
async def test_request_group_membership_allows_biocommons(
        test_client,
        mock_settings,
        normal_user,
        as_normal_user,
        test_db_session,
        persistent_factories,
        mocker,
):
    mock_settings.sbp_enabled = True
    group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.SBP.value)
    BiocommonsUserFactory.create_sync(
        group_memberships=[],
        id=normal_user.access_token.sub,
        email="user@biocommons.org.au"
    )

    resp = test_client.post(
        "/me/groups/request",
        json={"groups": [{"group_id": group.group_id, "request_reason": "Need SBP workflow access"}]},
    )

    assert resp.status_code == 200
    membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub,
        group_id=group.group_id,
        session=test_db_session,
    )
    assert membership.approval_status == ApprovalStatusEnum.PENDING

@respx.mock
def test_request_group_membership_after_rejection(
        test_client_with_email,
        normal_user,
        as_normal_user,
        mock_auth0_client,
        test_db_session,
        persistent_factories,
):
    admin_role = Auth0RoleFactory.create_sync(name="biocommons/role/tsi/admin")
    group = BiocommonsGroupFactory.create_sync(group_id="biocommons/group/tsi", admin_roles=[admin_role])
    user = BiocommonsUserFactory.create_sync(group_memberships=[], id=normal_user.access_token.sub)
    membership = GroupMembershipFactory.create_sync(
        group=group,
        user=user,
        approval_status=ApprovalStatusEnum.REJECTED.value,
        rejection_reason="Incomplete application",
    )
    test_db_session.commit()

    admin_info = Auth0UserDataFactory.build(email="admin@example.com")
    admin_stub = RoleUserDataFactory.build(user_id=admin_info.user_id, email=admin_info.email)
    mock_auth0_client.get_all_role_users.return_value = [admin_stub]
    mock_auth0_client.get_user.return_value = admin_info

    resp = test_client_with_email.post(
        "/me/groups/request",
        json={"groups": [{"group_id": group.group_id, "request_reason": "Resubmitting after addressing feedback"}]},
    )

    assert resp.status_code == 200
    results = resp.json()["results"]
    assert len(results) == 1
    assert results[0]["group_id"] == group.group_id
    assert results[0]["status"] == "pending"
    assert results[0]["message"] == f"Group membership for {group.group_id} requested successfully."

    test_db_session.refresh(membership)
    assert membership.approval_status == ApprovalStatusEnum.PENDING
    assert membership.rejection_reason is None
    assert membership.request_reason == "Resubmitting after addressing feedback"
    assert membership.requested_at is not None
    assert membership.updated_by is None

    history = GroupMembershipHistory.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub,
        group_id=group.group_id,
        session=test_db_session,
    )
    assert history[-1].approval_status == ApprovalStatusEnum.PENDING

    queued_emails = test_db_session.exec(select(EmailNotification)).all()
    assert len(queued_emails) == 2
    assert all(e.to_address == admin_info.email for e in queued_emails)
    assert all(e.status == EmailStatusEnum.PENDING for e in queued_emails)
    subjects = {e.subject for e in queued_emails}
    assert f"{group.name} Service Bundle request" in subjects
    assert f"Your {group.name} Service Bundle request has been received" in subjects


def test_request_group_membership_revoked_returns_conflict(
    test_client_with_email,
    normal_user,
    as_normal_user,
    mock_auth0_client,
    test_db_session,
    persistent_factories,
):
    group_id = GroupEnum.TSI.value
    group = BiocommonsGroupFactory.create_sync(group_id=group_id)
    user = BiocommonsUserFactory.create_sync(group_memberships=[], id=normal_user.access_token.sub)
    GroupMembershipFactory.create_sync(
        group=group,
        user=user,
        approval_status=ApprovalStatusEnum.REVOKED.value,
    )
    test_db_session.commit()

    resp = test_client_with_email.post(
        "/me/groups/request",
        json={"groups": [{"group_id": group_id, "request_reason": "Need access to resources"}]},
    )

    expected_group_name = group.name
    assert resp.status_code == 409
    assert resp.json()["detail"] == (
        "Your account has been revoked access to "
        f"{expected_group_name}, please contact support to access."
    )


def test_sbp_institution_check_blocks_multi_group_request(
    test_client,
    mock_settings,
    normal_user,
    as_normal_user,
    test_db_session,
    persistent_factories,
    mocker,
):
    """Institution check failure on SBP blocks the whole multi-group request, including TSI."""
    mock_settings.sbp_enabled = True
    tsi_group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.TSI.value)
    BiocommonsGroupFactory.create_sync(group_id=GroupEnum.SBP.value)
    BiocommonsUserFactory.create_sync(group_memberships=[], id=normal_user.access_token.sub)
    normal_user.access_token.email = "external@example.com"
    mocker.patch(
        "routers.user.is_australian_research_institution_email",
        new=AsyncMock(return_value=False),
    )

    resp = test_client.post(
        "/me/groups/request",
        json={
            "groups": [
                {"group_id": tsi_group.group_id, "request_reason": "Need TSI access"},
                {"group_id": GroupEnum.SBP.value, "request_reason": "Need SBP access"},
            ]
        },
    )

    assert resp.status_code == HTTPStatus.FORBIDDEN
    tsi_membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub, group_id=tsi_group.group_id, session=test_db_session
    )
    assert tsi_membership is None


@respx.mock
def test_request_multiple_groups(
    test_client_with_email,
    mock_settings,
    normal_user,
    as_normal_user,
    mock_auth0_client,
    test_db_session,
    persistent_factories,
    mocker,
):
    """Requesting two groups at once returns per-group results for both."""
    mock_settings.sbp_enabled = True
    admin_role = Auth0RoleFactory.create_sync(name="biocommons/role/tsi/admin")
    tsi_group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.TSI.value, admin_roles=[admin_role])
    sbp_group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.SBP.value)
    BiocommonsUserFactory.create_sync(group_memberships=[], id=normal_user.access_token.sub)

    admin_info = Auth0UserDataFactory.build(email="admin@example.com")
    admin_stub = RoleUserDataFactory.build(user_id=admin_info.user_id, email=admin_info.email)
    mock_auth0_client.get_all_role_users.return_value = [admin_stub]
    mock_auth0_client.get_user.return_value = admin_info
    mocker.patch(
        "routers.user.is_australian_research_institution_email",
        new=AsyncMock(return_value=True),
    )

    resp = test_client_with_email.post(
        "/me/groups/request",
        json={
            "groups": [
                {"group_id": tsi_group.group_id, "request_reason": "Need TSI access"},
                {"group_id": sbp_group.group_id, "request_reason": "Need SBP access"},
            ]
        },
    )

    assert resp.status_code == 200
    results = resp.json()["results"]
    assert len(results) == 2

    tsi_result = next(r for r in results if r["group_id"] == tsi_group.group_id)
    assert tsi_result["status"] == "pending"
    tsi_membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub, group_id=tsi_group.group_id, session=test_db_session
    )
    assert tsi_membership.approval_status == ApprovalStatusEnum.PENDING

    sbp_result = next(r for r in results if r["group_id"] == sbp_group.group_id)
    assert sbp_result["status"] == "pending"
    sbp_membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub, group_id=sbp_group.group_id, session=test_db_session
    )
    assert sbp_membership.approval_status == ApprovalStatusEnum.PENDING


def test_request_multiple_groups_fails_all_on_error(
    test_client_with_email,
    mock_settings,
    normal_user,
    as_normal_user,
    mock_auth0_client,
    test_db_session,
    persistent_factories,
    mocker,
):
    """If any group in the request fails validation, the whole request errors and nothing is committed."""
    mock_settings.sbp_enabled = True
    mocker.patch(
        "routers.user.is_australian_research_institution_email",
        new=AsyncMock(return_value=True),
    )
    tsi_group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.TSI.value)
    sbp_group = BiocommonsGroupFactory.create_sync(group_id=GroupEnum.SBP.value)
    user = BiocommonsUserFactory.create_sync(group_memberships=[], id=normal_user.access_token.sub)
    GroupMembershipFactory.create_sync(
        group=tsi_group,
        user=user,
        approval_status=ApprovalStatusEnum.PENDING.value,
    )
    test_db_session.commit()

    resp = test_client_with_email.post(
        "/me/groups/request",
        json={
            "groups": [
                {"group_id": tsi_group.group_id, "request_reason": "Already have pending"},
                {"group_id": sbp_group.group_id, "request_reason": "Would be new"},
            ]
        },
    )

    assert resp.status_code == HTTPStatus.CONFLICT
    sbp_membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub, group_id=sbp_group.group_id, session=test_db_session
    )
    assert sbp_membership is None


@respx.mock
def test_request_non_bundle_group_membership(
    test_client_with_email,
    normal_user,
    as_normal_user,
    mock_auth0_client,
    test_db_session,
    persistent_factories,
):
    """Requesting a valid group that is not a configured bundle fails"""
    admin_role = Auth0RoleFactory.create_sync(name="biocommons/role/custom/admin")
    group = BiocommonsGroupFactory.create_sync(
        group_id="biocommons/group/custom",
        admin_roles=[admin_role],
    )
    BiocommonsUserFactory.create_sync(group_memberships=[], id=normal_user.access_token.sub)

    admin_info = Auth0UserDataFactory.build(email="admin@example.com")
    admin_stub = RoleUserDataFactory.build(user_id=admin_info.user_id, email=admin_info.email)
    mock_auth0_client.get_all_role_users.return_value = [admin_stub]
    mock_auth0_client.get_user.return_value = admin_info

    resp = test_client_with_email.post(
        "/me/groups/request",
        json={"groups": [{"group_id": group.group_id, "request_reason": "Need custom access"}]},
    )

    assert resp.status_code == 404
    print(resp.json())
    assert resp.json()["detail"] == f'Group bundle with ID {group.group_id} not found'
    membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=normal_user.access_token.sub,
        group_id=group.group_id,
        session=test_db_session,
    )
    assert membership is None


def test_get_groups(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of groups"""
    user = BiocommonsUserFactory.create_sync()
    groups = BiocommonsGroupFactory.create_batch_sync(size=2)
    GroupMembershipFactory.create_sync(user=user, group=groups[0], approval_status=ApprovalStatusEnum.APPROVED)
    GroupMembershipFactory.create_sync(user=user, group=groups[1], approval_status=ApprovalStatusEnum.PENDING)
    test_db_session.flush()
    _act_as_user(mocker, user)
    response = test_client.get("/me/groups", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 2
    ids = [group["group_id"] for group in data]
    assert all(group.group_id in ids for group in groups)
    names = [group["group_name"] for group in data]
    assert all(group.name in names for group in groups)


def test_get_approved_groups(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of approved groups"""
    user = BiocommonsUserFactory.create_sync()
    groups = BiocommonsGroupFactory.create_batch_sync(size=2)
    approved_group = GroupMembershipFactory.create_sync(user=user, group=groups[0], approval_status=ApprovalStatusEnum.APPROVED)
    GroupMembershipFactory.create_sync(user=user, group=groups[1], approval_status=ApprovalStatusEnum.PENDING)
    test_db_session.flush()
    _act_as_user(mocker, user)
    response = test_client.get("/me/groups/approved", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    ids = [group["group_id"] for group in data]
    assert approved_group.group_id in ids


def test_get_pending_groups(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of pending groups"""
    user = BiocommonsUserFactory.create_sync()
    groups = BiocommonsGroupFactory.create_batch_sync(size=2)
    GroupMembershipFactory.create_sync(user=user, group=groups[0], approval_status=ApprovalStatusEnum.APPROVED)
    pending_group = GroupMembershipFactory.create_sync(user=user, group=groups[1], approval_status=ApprovalStatusEnum.PENDING)
    test_db_session.flush()
    _act_as_user(mocker, user)
    response = test_client.get("/me/groups/pending", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    ids = [group["group_id"] for group in data]
    assert pending_group.group_id in ids


def test_get_all_pending(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns combined list of pending groups and platforms"""
    user = BiocommonsUserFactory.create_sync()
    groups = BiocommonsGroupFactory.create_batch_sync(size=2)
    GroupMembershipFactory.create_sync(user=user, group=groups[0], approval_status=ApprovalStatusEnum.APPROVED)
    pending_group = GroupMembershipFactory.create_sync(user=user, group=groups[1], approval_status=ApprovalStatusEnum.PENDING)
    PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.GALAXY, approval_status=ApprovalStatusEnum.APPROVED)
    pending_platform = PlatformMembershipFactory.create_sync(user=user, platform_id=PlatformEnum.BPA_DATA_PORTAL, approval_status=ApprovalStatusEnum.PENDING)
    test_db_session.flush()
    _act_as_user(mocker, user)
    response = test_client.get("/me/all/pending", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data["groups"]) == 1
    group_ids = [group["group_id"] for group in data["groups"]]
    assert pending_group.group_id in group_ids
    assert len(data["platforms"]) == 1
    platform_ids = [platform["platform_id"] for platform in data["platforms"]]
    assert pending_platform.platform_id in platform_ids


def test_get_admin_platforms(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of platforms the user is an admin for"""
    admin_role = Auth0RoleFactory.create_sync(name="Admin")
    other_platform_role = Auth0RoleFactory.create_sync(name="Other Platform Role")
    user = BiocommonsUserFactory.create_sync()
    valid_platform = PlatformFactory.create_sync(id=PlatformEnum.GALAXY, admin_roles=[admin_role])
    invalid_platform = PlatformFactory.create_sync(id=PlatformEnum.BPA_DATA_PORTAL, admin_roles=[other_platform_role])
    test_db_session.flush()
    _act_as_user(mocker, user, roles=[admin_role.name])
    response = test_client.get("/me/platforms/admin-roles", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["id"] == valid_platform.id
    assert data[0]["name"] == valid_platform.name
    # Should not include relationships or other fields
    assert "admin_roles" not in data[0]
    assert "platform_role" not in data[0]
    returned_ids = [p["id"] for p in data]
    assert invalid_platform.id not in returned_ids


def test_get_admin_groups(test_client, test_db_session, mocker, persistent_factories):
    """Test that endpoint returns list of groups the user is an admin for"""
    admin_role = Auth0RoleFactory.create_sync(name="biocommons/role/test_group/admin")
    other_group_role = Auth0RoleFactory.create_sync(name="Other Group Role")
    user = BiocommonsUserFactory.create_sync()
    valid_group = BiocommonsGroupFactory.create_sync(
        group_id="biocommons/group/test_group",
        name="Test Group",
        short_name="testgrp",
        admin_roles=[admin_role]
    )
    invalid_group = BiocommonsGroupFactory.create_sync(
        group_id="biocommons/group/other",
        name="Other Group",
        short_name="other",
        admin_roles=[other_group_role]
    )
    test_db_session.flush()
    _act_as_user(mocker, user, roles=[admin_role.name])
    response = test_client.get("/me/groups/admin-roles", headers={"Authorization": "Bearer valid_token"})
    assert response.status_code == 200
    data = response.json()
    assert len(data) == 1
    assert data[0]["id"] == valid_group.group_id
    assert data[0]["name"] == valid_group.name
    assert data[0]["short_name"] == valid_group.short_name
    assert "admin_roles" not in data[0]
    assert "members" not in data[0]
    returned_ids = [g["id"] for g in data]
    assert invalid_group.group_id not in returned_ids


@pytest.mark.parametrize(
    ["endpoint", "payload"],
    [
        ("/me/profile/email/update", {"email": "new@example.com"}),
        ("/me/profile/email/continue", {"otp": "123456"}),
        ("/me/profile/name/update", {"first_name": "Jane", "last_name": "Smith"}),
        (
            "/me/profile/password/update",
            {
                "current_password": "CurrentPass123!",
                "new_password": "NewPass123!",
            },
        ),
    ],
)
def test_profile_update_endpoints_disallowed_for_aaf_accounts(
    endpoint,
    payload,
    test_client,
    test_db_session,
    mocker,
    persistent_factories,
):
    user = BiocommonsUserFactory.create_sync(account_type="aaf")
    test_db_session.commit()
    _act_as_user(mocker, user)

    response = test_client.post(
        endpoint,
        headers={"Authorization": "Bearer valid_token"},
        json=payload,
    )

    assert response.status_code == HTTPStatus.FORBIDDEN
    assert response.json() == {
        "detail": "You do not have permission to perform this action."
    }


@pytest.mark.parametrize(
    ("account_type", "user_id", "has_db_identity"),
    [
        ("auth0", "auth0|username-change", True),
        ("auth0", "oidc|AAF|username-change", True),
        ("aaf", "oidc|AAF|username-change", False),
        ("aaf", "auth0|username-change", True),
    ],
)
def test_update_username(
    test_client, test_db_session, mocker, persistent_factories, mock_auth0_client,
    mock_settings, account_type, user_id, has_db_identity,
):
    user = BiocommonsUserFactory.create_sync(
        id=user_id, username="old_username", account_type=account_type,
    )
    identities = []
    if has_db_identity:
        identities.append(Auth0Identity(
            connection=mock_settings.auth0_db_connection,
            provider="auth0",
            user_id="database-user",
            isSocial=False,
        ))
    auth0_user = Auth0UserDataFactory.build(
        user_id=user.id,
        username="new_username" if user_id.startswith("auth0|") and has_db_identity else None,
        identities=identities,
    )
    mock_auth0_client.get_user.return_value = auth0_user
    mock_auth0_client.update_user.return_value = auth0_user
    _act_as_user(mocker, user)
    response = test_client.post(
        "/me/profile/username/update",
        headers={"Authorization": "Bearer valid_token"},
        json={"username": "new_username"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["username"] == "new_username"
    test_db_session.refresh(user)
    assert user.username == "new_username"
    update_data = mock_auth0_client.update_user.call_args.kwargs["update_data"]
    assert update_data.username == ("new_username" if has_db_identity else None)
    assert update_data.connection == (mock_settings.auth0_db_connection if has_db_identity else None)
    if account_type == "aaf" or user_id.startswith("oidc|AAF|"):
        assert update_data.app_metadata.username == "new_username"
    else:
        assert update_data.app_metadata is None


def test_update_username_auth0_error(test_client, test_db_session, mocker, persistent_factories):
    """Test that update_username handles 400 error from Auth0 correctly."""
    user = BiocommonsUserFactory.create_sync(username="old_username")
    test_db_session.commit()
    user_id = user.id

    # Mock the Auth0 client to raise a 400 error
    error_response = Response(400, json={"message": "Username already exists"})
    mock_error = HTTPStatusError(
        message="400 Bad Request",
        request=Request("PATCH", "url"),
        response=error_response
    )
    mocker.patch("routers.user.Auth0Client.update_user", side_effect=mock_error)

    _act_as_user(mocker, user)

    response = test_client.post(
        "/me/profile/username/update",
        headers={"Authorization": "Bearer valid_token"},
        json={"username": "duplicate_username"},
    )

    assert response.status_code == 400
    assert response.json()["message"] == "Username already exists"

    # Verify username wasn't updated (needs fresh session due to rollback)
    with Session(test_db_session.get_bind()) as fresh_session:
        fresh_user = fresh_session.get(BiocommonsUser, user_id)
        assert fresh_user is not None
        assert fresh_user.username == "old_username"


def test_update_name(test_client, mocker, persistent_factories):
    """Test updating user's first and last name."""
    user = BiocommonsUserFactory.create_sync()
    mock_data = Auth0UserDataFactory.build(
        sub=user.id,
        name="Jane Smith",
        given_name="Jane",
        family_name="Smith"
    )
    mock_update = mocker.patch("routers.user.Auth0Client.update_user", return_value=mock_data)
    _act_as_user(mocker, user)

    response = test_client.post(
        "/me/profile/name/update",
        headers={"Authorization": "Bearer valid_token"},
        json={"first_name": "Jane", "last_name": "Smith"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "Jane Smith"
    assert data["given_name"] == "Jane"
    assert data["family_name"] == "Smith"

    call_args = mock_update.call_args
    update_data = call_args.kwargs["update_data"]
    assert update_data.given_name == "Jane"
    assert update_data.family_name == "Smith"
    assert update_data.name == "Jane Smith"


def test_update_name_requires_both_fields(test_client, mocker, persistent_factories):
    """Test that name update requires both first_name and last_name."""
    user = BiocommonsUserFactory.create_sync()
    _act_as_user(mocker, user)

    response = test_client.post(
        "/me/profile/name/update",
        headers={"Authorization": "Bearer valid_token"},
        json={},
    )

    assert response.status_code == 422
    # FastAPI will return validation error for missing required fields


def test_migrated_aaf_primary_user_can_change_profile_name(
    test_client, mocker, persistent_factories, mock_auth0_client,
):
    user = BiocommonsUserFactory.create_sync(
        id="oidc|AAF|migrated", account_type="auth0", email="new@example.com",
    )
    _act_as_user(mocker, user)
    federated_profile = UserInfoFactory.build(
        sub=user.id, name="Federated Name", email="old@example.edu.au",
    )
    auth0_user = Auth0UserDataFactory.build(user_id=user.id, name=federated_profile.name)
    mock_auth0_client.update_user.return_value = auth0_user
    mocker.patch("routers.user.get_user_data", new=AsyncMock(return_value=auth0_user))
    headers = {"Authorization": "Bearer valid_token"}

    response = test_client.post(
        "/me/profile/name/update",
        headers=headers,
        json={"first_name": "Jane", "last_name": "Smith"},
    )

    assert response.status_code == 200
    update_data = mock_auth0_client.update_user.call_args.kwargs["update_data"]
    assert update_data.name is None
    auth0_user.user_metadata = update_data.user_metadata
    with respx.mock:
        respx.get("https://mock-domain/userinfo").mock(
            return_value=Response(200, json=federated_profile.model_dump(mode="json"))
        )
        profile = test_client.get("/me/profile", headers=headers)

    assert profile.status_code == 200
    assert profile.json()["account_type"] == "auth0"
    assert profile.json()["name"] == "Jane Smith"
    assert profile.json()["given_name"] == "Jane"
    assert profile.json()["family_name"] == "Smith"


@pytest.mark.parametrize("account_type", ["auth0", "aaf"])
@pytest.mark.parametrize(
    "email, is_deleted, available",
    [
        ("new@example.com", False, True),
        ("USER@EXAMPLE.COM", False, True),
        ("TAKEN@EXAMPLE.COM", False, False),
        ("TAKEN@EXAMPLE.COM", True, False),
    ],
)
def test_profile_email_availability(
    test_client, test_db_session, mocker, persistent_factories,
    account_type, email, is_deleted, available,
):
    user = BiocommonsUserFactory.create_sync(email="user@example.com", account_type=account_type)
    BiocommonsUserFactory.create_sync(email="taken@example.com", is_deleted=is_deleted)
    test_db_session.commit()
    _act_as_user(mocker, user)

    response = test_client.get(
        "/me/profile/email/check-availability",
        headers={"Authorization": "Bearer valid_token"},
        params={"email": email},
    )

    assert response.status_code == 200
    assert response.json() == {
        "available": available,
        "field_errors": [] if available else [
            {"field": "email", "message": "Email is already in use by another user"},
        ],
    }
    assert test_db_session.exec(select(EmailChangeOtp)).all() == []


def test_profile_email_availability_requires_existing_account(
    test_client, test_db_session, mock_auth_token,
):
    response = test_client.get(
        "/me/profile/email/check-availability",
        headers={"Authorization": "Bearer valid_token"},
        params={"email": "new@example.com"},
    )

    assert response.status_code == 404
    assert response.json() == {"detail": "User not found"}


def test_profile_email_availability_rejects_invalid_email(
    test_client, test_db_session, mocker, persistent_factories,
):
    user = BiocommonsUserFactory.create_sync()
    _act_as_user(mocker, user)

    response = test_client.get(
        "/me/profile/email/check-availability",
        headers={"Authorization": "Bearer valid_token"},
        params={"email": "invalid"},
    )

    assert response.status_code == 422


def test_email_update_sends_otp(test_client, test_db_session, mocker, persistent_factories, mock_email_service):
    user = BiocommonsUserFactory.create_sync(email="old@example.com", email_verified=True)
    test_db_session.flush()
    _act_as_user(mocker, user)

    spy = mocker.spy(mock_email_service, "send")
    response = test_client.post(
        "/me/profile/email/update",
        headers={"Authorization": "Bearer valid_token"},
        json={"email": "new@example.com"},
    )

    assert response.status_code == 200
    entry = test_db_session.exec(
        select(EmailChangeOtp).where(
            EmailChangeOtp.user_id == user.id,
            EmailChangeOtp.is_active.is_(True),
        )
    ).one_or_none()
    assert entry is not None
    assert entry.target_email == "new@example.com"
    assert spy.call_count == 1


@pytest.mark.parametrize("is_deleted", [False, True])
def test_email_update_rejects_email_claimed_after_availability_check(
    test_client, test_db_session, mocker, persistent_factories, mock_email_service, is_deleted,
):
    user = BiocommonsUserFactory.create_sync(email="user1@example.com", email_verified=True)
    _act_as_user(mocker, user)

    availability = test_client.get(
        "/me/profile/email/check-availability",
        headers={"Authorization": "Bearer valid_token"},
        params={"email": "existing@example.com"},
    )
    assert availability.status_code == 200
    assert availability.json()["available"] is True

    BiocommonsUserFactory.create_sync(
        email="EXISTING@EXAMPLE.COM", email_verified=True, is_deleted=is_deleted,
    )
    test_db_session.commit()

    response = test_client.post(
        "/me/profile/email/update",
        headers={"Authorization": "Bearer valid_token"},
        json={"email": "existing@example.com"},
    )

    assert response.status_code == 400
    data = response.json()
    assert data["message"] == "Email is already in use by another user"
    assert len(data["field_errors"]) == 1
    assert data["field_errors"][0]["field"] == "email"
    assert data["field_errors"][0]["message"] == "Email is already in use by another user"


def test_email_continue_rejects_email_claimed_after_otp_sent(
    test_client, test_db_session, mocker, persistent_factories, mock_auth0_client,
):
    user = BiocommonsUserFactory.create_sync(email="old@example.com", email_verified=True)
    _act_as_user(mocker, user)
    now = datetime.now(timezone.utc)
    otp_entry = EmailChangeOtp(
        user_id=user.id,
        target_email="new@example.com",
        otp_hash=hashlib.sha256(b"123456").hexdigest(),
        created_at=now,
        expires_at=now + timedelta(minutes=10),
        window_start=now,
    )
    test_db_session.add(otp_entry)
    test_db_session.commit()
    BiocommonsUserFactory.create_sync(email="NEW@EXAMPLE.COM")

    response = test_client.post(
        "/me/profile/email/continue",
        headers={"Authorization": "Bearer valid_token"},
        json={"otp": "123456"},
    )

    assert response.status_code == 409
    assert response.json() == {"detail": "Email is already in use by another user"}
    mock_auth0_client.update_user.assert_not_called()
    test_db_session.refresh(user)
    test_db_session.refresh(otp_entry)
    assert user.email == "old@example.com"
    assert otp_entry.is_active


@pytest.mark.parametrize("user_id", ["auth0|email-change", "oidc|AAF|email-change"])
def test_email_continue_updates_user(test_client, test_db_session, mocker, persistent_factories, user_id):
    user = BiocommonsUserFactory.create_sync(id=user_id, email="old@example.com", email_verified=True)
    test_db_session.flush()
    _act_as_user(mocker, user)

    code = "123456"
    hashed = hashlib.sha256(code.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    otp_entry = EmailChangeOtp(
        user_id=user.id,
        target_email="new@example.com",
        otp_hash=hashed,
        created_at=now,
        expires_at=now + timedelta(minutes=10),
        window_start=now,
    )
    test_db_session.add(otp_entry)
    test_db_session.commit()

    has_aaf_primary = user_id.startswith("oidc|AAF|")
    updated_user = Auth0UserDataFactory.build(
        user_id=user.id,
        email="institutional@example.edu.au" if has_aaf_primary else "new@example.com",
        email_verified=not has_aaf_primary,
        app_metadata=Auth0ReadAppMetadata(registration_from="biocommons", account_type="auth0"),
    )
    current_auth0_user = Auth0UserDataFactory.build(
        sub=user.id,
        email=user.email,
        app_metadata=Auth0ReadAppMetadata(registration_from="biocommons", account_type="auth0"),
    )
    mocker.patch("routers.user.Auth0Client.update_user", return_value=updated_user)
    mocker.patch("routers.user.Auth0Client.get_user", return_value=current_auth0_user)

    response = test_client.post(
        "/me/profile/email/continue",
        headers={"Authorization": "Bearer valid_token"},
        json={"otp": code},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["email"] == "new@example.com"

    test_db_session.refresh(user)
    assert user.email == "new@example.com"
    assert user.email_verified

    history = test_db_session.exec(
        select(BiocommonsUserHistory).where(BiocommonsUserHistory.user_id == user.id)
    ).one()
    assert history.email == "old@example.com"
    assert history.change == "email_update"

    remaining_active = test_db_session.exec(
        select(EmailChangeOtp).where(
            EmailChangeOtp.user_id == user.id,
            EmailChangeOtp.is_active.is_(True),
        )
    ).one_or_none()
    assert remaining_active is None


def _setup_email_change_with_sbp(
    test_db_session,
    mocker,
    mock_auth0_client,
    *,
    new_email: str = "new@example.com",
):
    """
    Shared setup for the SBP-revocation-on-email-change tests: a user holding an
    approved SBP bundle, a pending OTP for a new email, and Auth0 mocks. Returns
    (user, sbp_membership, code).
    """
    user = BiocommonsUserFactory.create_sync(email="old@institution.edu.au", email_verified=True)
    sbp_group = BiocommonsGroupFactory.create_sync(
        group_id=GroupEnum.SBP.value,
        name="Structural Biology Platform Bundle",
        short_name="SBP",
    )
    sbp_membership = GroupMembershipFactory.create_sync(
        user=user,
        group=sbp_group,
        group_id=sbp_group.group_id,
        approval_status=ApprovalStatusEnum.APPROVED,
    )
    test_db_session.flush()
    _act_as_user(mocker, user)

    code = "123456"
    hashed = hashlib.sha256(code.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    otp_entry = EmailChangeOtp(
        user_id=user.id,
        target_email=new_email,
        otp_hash=hashed,
        created_at=now,
        expires_at=now + timedelta(minutes=10),
        window_start=now,
    )
    test_db_session.add(otp_entry)
    test_db_session.commit()

    updated_user = Auth0UserDataFactory.build(
        sub=user.id,
        email=new_email,
        email_verified=True,
        app_metadata=Auth0ReadAppMetadata(registration_from="biocommons"),
    )
    mock_auth0_client.update_user.return_value = updated_user
    mock_auth0_client.get_role_by_name.return_value = MagicMock(id="role_sbp")
    return user, sbp_membership, code


def test_email_continue_revokes_sbp_for_non_institutional_email(
    test_client, test_db_session, mocker, persistent_factories, mock_auth0_client
):
    user, sbp_membership, code = _setup_email_change_with_sbp(
        test_db_session, mocker, mock_auth0_client
    )
    institution_check = mocker.patch(
        "routers.user.check_australian_research_institution_email",
        new=AsyncMock(return_value=False),
    )

    response = test_client.post(
        "/me/profile/email/continue",
        headers={"Authorization": "Bearer valid_token"},
        json={"otp": code},
    )

    assert response.status_code == 200
    institution_check.assert_awaited_once_with("new@example.com")

    test_db_session.refresh(sbp_membership)
    assert sbp_membership.approval_status == ApprovalStatusEnum.REVOKED
    assert sbp_membership.revocation_reason == (
        "Email changed to a non-Australian institutional address."
    )
    # Recorded as an automatic change, not a self-revocation by the user
    assert sbp_membership.updated_by is None
    # Backing Auth0 role removed
    mock_auth0_client.get_role_by_name.assert_called_once_with(GroupEnum.SBP.value)
    mock_auth0_client.remove_roles_from_user.assert_called_once_with(
        user_id=user.id, role_id="role_sbp"
    )


def test_email_continue_keeps_sbp_for_institutional_email(
    test_client, test_db_session, mocker, persistent_factories, mock_auth0_client
):
    _, sbp_membership, code = _setup_email_change_with_sbp(
        test_db_session, mocker, mock_auth0_client
    )
    mocker.patch(
        "routers.user.check_australian_research_institution_email",
        new=AsyncMock(return_value=True),
    )

    response = test_client.post(
        "/me/profile/email/continue",
        headers={"Authorization": "Bearer valid_token"},
        json={"otp": code},
    )

    assert response.status_code == 200
    test_db_session.refresh(sbp_membership)
    assert sbp_membership.approval_status == ApprovalStatusEnum.APPROVED
    mock_auth0_client.remove_roles_from_user.assert_not_called()


def test_email_continue_keeps_sbp_when_institution_check_indeterminate(
    test_client, test_db_session, mocker, persistent_factories, mock_auth0_client
):
    """An upstream outage (None) must not strip a user's existing SBP access."""
    _, sbp_membership, code = _setup_email_change_with_sbp(
        test_db_session, mocker, mock_auth0_client
    )
    mocker.patch(
        "routers.user.check_australian_research_institution_email",
        new=AsyncMock(return_value=None),
    )

    response = test_client.post(
        "/me/profile/email/continue",
        headers={"Authorization": "Bearer valid_token"},
        json={"otp": code},
    )

    assert response.status_code == 200
    test_db_session.refresh(sbp_membership)
    assert sbp_membership.approval_status == ApprovalStatusEnum.APPROVED
    mock_auth0_client.remove_roles_from_user.assert_not_called()


def _make_auth0_identity(connection: str, user_id: str) -> Auth0Identity:
    return Auth0Identity(
        connection=connection,
        provider="auth0",
        user_id=user_id,
        isSocial=False,
    )


def _mock_password_change_user(mocker, db_user, connection: str = "Username-Password-Authentication"):
    """
    Helper to patch get_user_data and set the authenticated user context.
    """
    _act_as_user(mocker, db_user)
    auth0_user = Auth0UserDataFactory.build(
        user_id=db_user.id,
        email=db_user.email,
        username=db_user.username,
        identities=[_make_auth0_identity(connection=connection, user_id=db_user.id)],
    )
    mocker.patch("routers.user.get_user_data", new=AsyncMock(return_value=auth0_user))
    mocker.patch("routers.user.get_management_token", return_value="mgmt-token")
    return auth0_user


@pytest.mark.parametrize("user_id", ["auth0|password-change", "oidc|AAF|password-change"])
def test_change_password_success(test_client, test_db_session, mocker, persistent_factories, user_id):
    """Password change succeeds when Auth0 accepts the new password."""
    user = BiocommonsUserFactory.create_sync(id=user_id, email="test@example.com")
    test_db_session.flush()
    auth0_user = _mock_password_change_user(mocker, user)
    if user_id.startswith("oidc|AAF|"):
        auth0_user.username = None
        auth0_user.email = "old@example.edu.au"

    with respx.mock:
        password_grant = respx.post("https://mock-domain/oauth/token").mock(
            return_value=Response(200, json={"access_token": "access", "token_type": "Bearer"})
        )
        respx.patch(f"https://mock-domain/api/v2/users/{user.id}").mock(
            return_value=Response(200, json=auth0_user.model_dump(mode="json"))
        )

        response = test_client.post(
            "/me/profile/password/update",
            headers={"Authorization": "Bearer valid_token"},
            json={
                "current_password": "CurrentPass123!",
                "new_password": "NewPass123!",
            },
        )

    assert response.status_code == 200
    assert parse_qs(password_grant.calls.last.request.content.decode())["username"] == [user.email]


def test_change_password_invalid_current_password(test_client, test_db_session, mocker, persistent_factories):
    """Password change fails when the current password is wrong."""
    user = BiocommonsUserFactory.create_sync()
    test_db_session.flush()
    _mock_password_change_user(mocker, user)

    with respx.mock:
        respx.post("https://mock-domain/oauth/token").mock(
            return_value=Response(403, json={"error": "invalid_grant"})
        )

        response = test_client.post(
            "/me/profile/password/update",
            headers={"Authorization": "Bearer valid_token"},
            json={
                "current_password": "WrongPass123!",
                "new_password": "AnotherPass123!",
            },
        )

    assert response.status_code == 400
    response_data = response.json()
    assert response_data["message"] == "Current password is incorrect"
    assert len(response_data["field_errors"]) == 1
    assert response_data["field_errors"][0]["field"] == "currentPassword"


def test_change_password_disallows_external_identity(test_client, mocker, persistent_factories):
    """Accounts without the configured connection cannot change their password."""
    user = BiocommonsUserFactory.create_sync()
    _act_as_user(mocker, user)
    auth0_user = Auth0UserDataFactory.build(
        user_id=user.id,
        email=user.email,
        username=user.username,
        identities=[_make_auth0_identity(connection="google-oauth2", user_id=user.id)],
    )
    mocker.patch("routers.user.get_user_data", new=AsyncMock(return_value=auth0_user))
    mocker.patch("routers.user.get_management_token", return_value="mgmt-token")

    response = test_client.post(
        "/me/profile/password/update",
        headers={"Authorization": "Bearer valid_token"},
        json={
            "current_password": "CurrentPass123!",
            "new_password": "BrandNew123!",
        },
    )

    assert response.status_code == 400
    assert "not supported" in response.json()["message"]


def test_migrate_password_success(
        test_client,
        mock_verify_action_token,
        mock_auth0_client,
        mock_settings
):
    """
    Test that migrate_password successfully triggers password change when token is valid.
    """
    # Setup mocks
    mock_verify_action_token.return_value = {"email": "user@example.com", "sub": "auth0|123"}

    payload = {
        "session_token": "valid_token",
        "client_id": "test_client_id"
    }

    response = test_client.post("/me/migration/update-password", json=payload)

    # Assertions
    assert response.status_code == 200
    assert response.json() == {"message": "Password change initiated successfully"}

    mock_verify_action_token.assert_called_once_with("valid_token", settings=mock_settings)
    mock_auth0_client.trigger_password_change.assert_called_once_with(
        user_email="user@example.com",
        client_id="test_client_id",
        settings=mock_settings
    )


def test_migrate_password_invalid_token(
        test_client,
        mock_verify_action_token,
        mock_auth0_client
):
    """
    Test that migrate_password fails when verify_action_token raises an exception.
    """
    # Setup mock to raise 401 (mimicking verify_action_token behavior)
    mock_verify_action_token.side_effect = HTTPException(status_code=401, detail="invalid session_token")

    payload = {
        "session_token": "invalid_token",
        "client_id": "test_client_id"
    }

    response = test_client.post("/me/migration/update-password", json=payload)

    # Assertions
    assert response.status_code == 401
    assert response.json()["detail"] == "invalid session_token"
    mock_auth0_client.trigger_password_change.assert_not_called()


def test_migrate_password_auth0_error(
        test_client,
        mock_verify_action_token,
        mock_auth0_client,
):
    """
    Test that errors from Auth0 client are propagated (if not handled explicitly in endpoint).
    """
    mock_verify_action_token.return_value = {"email": "user@example.com", "sub": "auth0|123"}
    mock_auth0_client.trigger_password_change.side_effect = Exception("Auth0 connection error")

    payload = {
        "session_token": "valid_token",
        "client_id": "test_client_id"
    }

    with pytest.raises(Exception) as excinfo:
        test_client.post("/me/migration/update-password", json=payload)

    assert str(excinfo.value) == "Auth0 connection error"


def test_migrate_password_missing_claims(
        test_client,
        mock_verify_action_token,
        mock_auth0_client
):
    """
    Test that migrate_password raises 400 when sub or email is missing in the payload.
    """
    # Payload missing 'email'
    mock_verify_action_token.return_value = {"sub": "auth0|123"}

    payload = {
        "session_token": "token_missing_email",
        "client_id": "test_client_id"
    }

    response = test_client.post("/me/migration/update-password", json=payload)
    assert response.status_code == 400
    assert "Invalid session token" in response.json()["detail"]
    mock_auth0_client.trigger_password_change.assert_not_called()


def test_resend_verification_email_success(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mock_settings,
    mocker,
):
    mocker.patch("routers.user.validate_recaptcha", return_value=True)
    mock_verify_action_token.return_value = {
        "purpose": "unverified_email_resend",
        "user_id": "auth0|123",
    }

    payload = {
        "session_token": "valid_token",
        "recaptcha_token": "valid_recaptcha",
    }

    response = test_client.post("/me/email-verification/resend", json=payload)

    assert response.status_code == 200
    assert response.json() == {"message": "Verification email sent successfully"}
    mock_verify_action_token.assert_called_once_with("valid_token", settings=mock_settings)
    mock_auth0_client.resend_verification_email.assert_called_once_with(
        user_id="auth0|123"
    )


def test_resend_verification_email_invalid_recaptcha(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mocker,
):
    mocker.patch("routers.user.validate_recaptcha", return_value=False)

    payload = {
        "session_token": "valid_token",
        "recaptcha_token": "invalid_recaptcha",
    }

    response = test_client.post("/me/email-verification/resend", json=payload)

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid recaptcha token, please try again"
    mock_verify_action_token.assert_not_called()
    mock_auth0_client.resend_verification_email.assert_not_called()


def test_resend_verification_email_missing_user_id(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mocker,
):
    mocker.patch("routers.user.validate_recaptcha", return_value=True)
    mock_verify_action_token.return_value = {"purpose": "unverified_email_resend", "email": "user@example.com"}

    payload = {
        "session_token": "valid_token",
        "recaptcha_token": "valid_recaptcha",
    }

    response = test_client.post("/me/email-verification/resend", json=payload)

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid session token: missing user id"
    mock_auth0_client.resend_verification_email.assert_not_called()


def test_resend_verification_email_accepts_user_id_claim(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mocker,
):
    mocker.patch("routers.user.validate_recaptcha", return_value=True)
    mock_verify_action_token.return_value = {
        "purpose": "unverified_email_resend",
        "user_id": "auth0|from-user-id-claim",
    }

    payload = {
        "session_token": "valid_token",
        "recaptcha_token": "valid_recaptcha",
    }

    response = test_client.post("/me/email-verification/resend", json=payload)

    assert response.status_code == 200
    mock_auth0_client.resend_verification_email.assert_called_once_with(
        user_id="auth0|from-user-id-claim"
    )


def test_resend_verification_email_wrong_purpose(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mocker,
):
    mocker.patch("routers.user.validate_recaptcha", return_value=True)
    mock_verify_action_token.return_value = {
        "purpose": "migration_password_reset",
        "user_id": "auth0|123",
    }

    payload = {
        "session_token": "valid_token",
        "recaptcha_token": "valid_recaptcha",
    }

    response = test_client.post("/me/email-verification/resend", json=payload)

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid session token: wrong purpose"
    mock_auth0_client.resend_verification_email.assert_not_called()


def test_finish_migrate_password_success(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mock_settings,
    test_db_session,
):
    """
    Test that finish_migrate_password updates user metadata and redirects correctly.
    """
    user_id = "auth0|migrate-me"
    state = "some_auth0_state"
    mock_verify_action_token.return_value = {"sub": user_id}
    mock_settings.auth0_custom_domain = "https://auth.example.com"
    mock_auth0_client.get_user.return_value = Auth0UserDataFactory.build(email="user@example.com")

    params = {
        "state": state,
        "session_token": "valid_finish_token"
    }

    # Use follow_redirects=False to inspect the RedirectResponse
    response = test_client.get("/me/migration/password-changed", params=params, follow_redirects=False)
    assert response.status_code == HTTPStatus.TEMPORARY_REDIRECT
    assert response.headers["location"] == f"https://auth.example.com/continue?state={state}"
    # Verify Auth0 update call
    mock_auth0_client.update_user.assert_called_once()
    call_args = mock_auth0_client.update_user.call_args
    assert call_args.kwargs["user_id"] == user_id
    assert call_args.kwargs["update_data"].app_metadata.user_needs_migration is False


def test_finish_migrate_password_queues_welcome_email(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mock_settings,
    test_db_session,
):
    """
    Test that finish_migrate_password queues a welcome email when the user has an email address.
    """
    user_id = "auth0|migrate-me"
    mock_verify_action_token.return_value = {"sub": user_id}
    mock_settings.auth0_custom_domain = "https://auth.example.com"
    mock_auth0_client.get_user.return_value = Auth0UserDataFactory.build(email="user@example.com")

    test_client.get(
        "/me/migration/password-changed",
        params={"state": "s", "session_token": "tok"},
        follow_redirects=False,
    )

    queued_emails = test_db_session.exec(select(EmailNotification)).all()
    assert len(queued_emails) == 1
    assert queued_emails[0].to_address == "user@example.com"
    assert queued_emails[0].subject == "Welcome to BioCommons Access"


def test_finish_migrate_password_no_email_skips_welcome_email(
    test_client,
    mock_verify_action_token,
    mock_auth0_client,
    mock_settings,
    test_db_session,
):
    """
    Test that finish_migrate_password does not queue an email when Auth0 returns no email address.
    """
    from unittest.mock import MagicMock as _MagicMock
    mock_verify_action_token.return_value = {"sub": "auth0|migrate-me"}
    mock_settings.auth0_custom_domain = "https://auth.example.com"
    no_email_user = _MagicMock()
    no_email_user.email = None
    mock_auth0_client.get_user.return_value = no_email_user

    test_client.get(
        "/me/migration/password-changed",
        params={"state": "s", "session_token": "tok"},
        follow_redirects=False,
    )

    queued_emails = test_db_session.exec(select(EmailNotification)).all()
    assert len(queued_emails) == 0


def test_finish_migrate_password_invalid_token(
    test_client,
    mock_verify_action_token,
    mock_auth0_client
):
    """
    Test that finish_migrate_password fails when the token is invalid.
    """
    mock_verify_action_token.side_effect = HTTPException(status_code=401, detail="invalid session_token")

    params = {
        "state": "state",
        "session_token": "expired_token"
    }

    response = test_client.get("/me/migration/password-changed", params=params)

    assert response.status_code == 401
    mock_auth0_client.update_user.assert_not_called()


def test_finish_migrate_password_missing_sub(
    test_client,
    mock_verify_action_token,
    mock_auth0_client
):
    """
    Test that finish_migrate_password raises 400 when sub is missing in the payload.
    """
    # Payload missing 'sub'
    mock_verify_action_token.return_value = {"email": "user@example.com"}

    params = {
        "state": "some_state",
        "session_token": "token_missing_sub"
    }

    response = test_client.get("/me/migration/password-changed", params=params)
    assert response.status_code == 400
    assert "Invalid session token" in response.json()["detail"]
    mock_auth0_client.update_user.assert_not_called()


def test_delete_own_account_success(
    test_client,
    test_db_session,
    mocker,
    persistent_factories,
    mock_auth0_client,
):
    """User can delete their own account; DB user is soft-deleted and Auth0 is blocked."""
    db_user = BiocommonsUserFactory.create_sync(group_memberships=[], platform_memberships=[])
    test_db_session.flush()

    _act_as_user(mocker, db_user)

    response = test_client.post("/me/profile/delete", headers={"Authorization": "Bearer valid_token"})

    assert response.status_code == 200
    assert response.json() == {"message": "Account deleted successfully."}

    mock_auth0_client.update_user.assert_called_once()
    call_kwargs = mock_auth0_client.update_user.call_args.kwargs
    assert call_kwargs["user_id"] == db_user.id
    assert call_kwargs["update_data"].blocked is True

    test_db_session.refresh(db_user)
    assert db_user.is_deleted is True


def test_delete_own_account_requires_auth(test_client):
    """Unauthenticated request to delete account is rejected."""
    response = test_client.post("/me/profile/delete")
    assert response.status_code == 401
