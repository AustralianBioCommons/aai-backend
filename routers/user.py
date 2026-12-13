import asyncio
import http
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Dict

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status
from httpx2 import AsyncClient, HTTPError, HTTPStatusError
from loguru import logger
from pydantic import AliasPath, AwareDatetime, BaseModel, Field, HttpUrl
from pydantic import BaseModel as PydanticBaseModel
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session
from starlette.responses import RedirectResponse

from auth.account_permissions import AccountActions, require_account_permission
from auth.management import get_management_token
from auth.otp import OTP_EXPIRATION_MINUTES, OneTimePassword
from auth.ses import EmailService, get_email_service
from auth.user_permissions import (
    get_db_user,
    get_db_user_or_404,
    get_session_user,
    user_is_general_admin,
)
from auth.validator import verify_action_token
from auth0.client import Auth0Client, UpdateUserData, get_auth0_client
from auth0.user_info import UserInfo, get_auth0_user_info
from biocommons.bundles import BUNDLES, BiocommonsBundle
from biocommons.emails import (
    compose_bundle_request_confirmation_email,
    compose_group_approval_email,
    compose_welcome_email,
    format_first_name,
    get_group_admin_contacts,
    get_requester_identity,
)
from biocommons.groups import GroupId
from config import Settings, get_settings
from db.models import (
    BiocommonsGroup,
    BiocommonsUser,
    EmailChangeOtp,
    GroupMembership,
    Platform,
    PlatformMembership,
)
from db.setup import get_db_session
from db.types import ApprovalStatusEnum, GroupEnum
from dependencies.utils import request_time
from register.tokens import validate_recaptcha
from schemas.biocommons import (
    Auth0UserData,
    BiocommonsAppMetadataUpdate,
    BiocommonsEmail,
    BiocommonsFirstName,
    BiocommonsLastName,
    BiocommonsUserAccountType,
    BiocommonsUserMetadata,
    BiocommonsUsername,
    PasswordChangeRequest,
    ProfileNameOverride,
    UserProfileData,
)
from schemas.responses import AvailabilityResponse, FieldError, FieldErrorResponse
from schemas.user import SessionUser
from services.email_availability import (
    check_email_conflict,
    is_email_available_for_change,
)
from services.email_queue import enqueue_email
from services.institutions import (
    check_australian_research_institution_email,
    is_australian_research_institution_email,
)

router = APIRouter(
    prefix="/me", tags=["user"], responses={401: {"description": "Unauthorized"}}
)


class PlatformMembershipData(PydanticBaseModel):
    platform_id: str
    approval_status: str


class GroupMembershipData(PydanticBaseModel):
    """
    Data model for group membership, when returned from the API.
    Should be created automatically from GroupMembership when
    setting a response_model on a route.
    """
    group_id: str
    approval_status: str
    # Get group_name from the nested group object
    group_name: str = Field(validation_alias=AliasPath("group", "name"))


class CombinedMembershipData(PydanticBaseModel):
    platforms: list[PlatformMembershipData]
    groups: list[GroupMembershipData]


class PlatformAdminData(PydanticBaseModel):
    """
    Data model for platform admin response.
    """
    id: str
    name: str


class GroupAdminData(PydanticBaseModel):
    """
    Data model for group admin response.
    """
    id: str = Field(validation_alias="group_id")
    name: str
    short_name: str


class EmailChangeRequest(BaseModel):
    email: BiocommonsEmail


class EmailChangeContinueRequest(BaseModel):
    otp: Annotated[str, Field(min_length=1)]


async def get_user_data(
    user: SessionUser, settings: Annotated[Settings, Depends(get_settings)]
) -> Auth0UserData:
    """Fetch and return user data from Auth0."""
    url = f"https://{settings.auth0_domain}/api/v2/users/{user.access_token.sub}"
    token = get_management_token(settings=settings)
    headers = {"Authorization": f"Bearer {token}"}

    try:
        async with AsyncClient() as client:
            response = await client.get(url, headers=headers)
            if response.status_code != 200:
                raise HTTPException(
                    status_code=403,
                    detail="Failed to fetch user data",
                )
            return Auth0UserData(**response.json())
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=403, detail=f"Failed to fetch user data: {str(e)}"
        )


async def update_user_metadata(
    user_id: str, token: str, metadata: Dict[str, Any]
) -> Dict[str, Any]:
    """Utility function to update user metadata in Auth0."""
    url = f"https://{get_settings().auth0_domain}/api/v2/users/{user_id}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    try:
        async with AsyncClient() as client:
            response = await client.patch(
                url, headers=headers, json={"app_metadata": metadata}
            )
            if response.status_code != 200:
                raise HTTPException(
                    status_code=403,
                    detail="Failed to update user metadata",
                )
            return response.json()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=403,
            detail=f"Failed to update user metadata: {str(e)}",
        )


@router.get("/profile", response_model=UserProfileData)
async def get_profile(
    response: Response,
    user_info: Annotated[UserInfo, Depends(get_auth0_user_info)],
    db_user: Annotated[BiocommonsUser, Depends(get_db_user)],
    user: Annotated[SessionUser, Depends(get_session_user)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    response.headers["Cache-Control"] = "no-store"
    profile = UserProfileData.from_db_user(db_user, auth0_user_info=user_info)
    if db_user.account_type == BiocommonsUserAccountType.AUTH0 and db_user.id.startswith("oidc|AAF|"):
        try:
            metadata = (await get_user_data(user, settings)).user_metadata
        except (HTTPException, HTTPError):
            logger.warning("Could not load the saved profile name for {}", db_user.id)
        else:
            if metadata and metadata.profile_name:
                return profile.model_copy(
                    update=metadata.profile_name.model_dump(mode="json", exclude_none=True),
                )
    return profile


@router.get("/platforms",
            response_model=list[PlatformMembershipData],)
async def get_platforms(
        user: Annotated[SessionUser, Depends(get_session_user)],
        db_session: Annotated[Session, Depends(get_db_session)],
):
    return PlatformMembership.get_by_user_id(user_id=user.access_token.sub, session=db_session)


@router.get(
    "/platforms/approved",
    response_model=list[PlatformMembershipData],
)
async def get_approved_platforms(
        user: Annotated[SessionUser, Depends(get_session_user)],
        db_session: Annotated[Session, Depends(get_db_session)],
):
    """Get approved platforms for the current user."""
    return PlatformMembership.get_by_user_id(user_id=user.access_token.sub,
                                              approval_status=ApprovalStatusEnum.APPROVED,
                                              session=db_session)


@router.get(
    "/platforms/pending",
    response_model=list[PlatformMembershipData],
)
async def get_pending_platforms(
        user: Annotated[SessionUser, Depends(get_session_user)],
        db_session: Annotated[Session, Depends(get_db_session)],
):
    """Get pending platforms for the current user."""
    return PlatformMembership.get_by_user_id(user_id=user.access_token.sub,
                                              approval_status=ApprovalStatusEnum.PENDING,
                                              session=db_session)


@router.get(
    "/platforms/admin-roles",
    response_model=list[PlatformAdminData],
    description="Get platforms for which the current user has admin privileges.",
)
async def get_admin_platforms(
    user: Annotated[SessionUser, Depends(get_session_user)],
    db_session: Annotated[Session, Depends(get_db_session)],
):
    """Get platforms for which the current user has admin privileges."""
    user_roles = user.access_token.biocommons_roles
    return Platform.get_for_admin_roles(role_names=user_roles, session=db_session)


@router.get("/groups",
            response_model=list[GroupMembershipData],)
async def get_groups(
        user: Annotated[SessionUser, Depends(get_session_user)],
        db_session: Annotated[Session, Depends(get_db_session)],
):
    return GroupMembership.get_by_user_id(user_id=user.access_token.sub, session=db_session)


@router.get("/groups/approved",
            response_model=list[GroupMembershipData],)
async def get_approved_groups(
        user: Annotated[SessionUser, Depends(get_session_user)],
        db_session: Annotated[Session, Depends(get_db_session)],
):
    return GroupMembership.get_by_user_id(user_id=user.access_token.sub,
                                         approval_status=ApprovalStatusEnum.APPROVED,
                                         session=db_session)


@router.get("/groups/pending",
            response_model=list[GroupMembershipData],)
async def get_pending_groups(
        user: Annotated[SessionUser, Depends(get_session_user)],
        db_session: Annotated[Session, Depends(get_db_session)],
):
    return GroupMembership.get_by_user_id(user_id=user.access_token.sub,
                                          approval_status=ApprovalStatusEnum.PENDING,
                                          session=db_session)


@router.get(
    "/groups/admin-roles",
    response_model=list[GroupAdminData],
    description="Get groups for which the current user has admin privileges.",
)
async def get_admin_groups(
    user: Annotated[SessionUser, Depends(get_session_user)],
    db_session: Annotated[Session, Depends(get_db_session)],
):
    """Get groups for which the current user has admin privileges."""
    user_roles = user.access_token.biocommons_roles
    return BiocommonsGroup.get_for_admin_roles(role_names=user_roles, session=db_session)


class GroupRequest(BaseModel):
    group_id: GroupId
    request_reason: str


class GroupAccessRequestData(BaseModel):
    groups: list[GroupRequest]


class GroupAccessRequestResult(BaseModel):
    group_id: str
    status: ApprovalStatusEnum
    message: str


class GroupAccessRequestResponse(BaseModel):
    results: list[GroupAccessRequestResult]


def get_bundle_for_group_id(group_id: str) -> BiocommonsBundle | None:
    """
    Get bundle info for a given group ID.
    """
    return next(
        (bundle for bundle in BUNDLES.values() if bundle.group_id.value == group_id),
        None,
    )


def _process_single_group_request(
    request_data: GroupRequest,
    request_time: AwareDatetime,
    user: SessionUser,
    db_user: BiocommonsUser,
    auth0_client: Auth0Client,
    db_session: Session,
    settings: Settings,
) -> GroupAccessRequestResult:
    """
    Process a single group access request. Raises HTTPException on any validation
    failure. Does not commit the session — the caller commits once all groups succeed.
    """
    group_id = request_data.group_id
    bundle_info = get_bundle_for_group_id(group_id)
    if bundle_info is None:
        raise HTTPException(
            status_code=http.HTTPStatus.NOT_FOUND,
            detail=f"Group bundle with ID {group_id} not found",
        )

    existing_membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=user.access_token.sub,
        group_id=group_id,
        session=db_session,
    )
    membership: GroupMembership
    if existing_membership is not None:
        if existing_membership.approval_status == ApprovalStatusEnum.REVOKED:
            group_name = group_id
            if existing_membership.group is None:
                db_session.refresh(existing_membership, attribute_names=["group"])
            if existing_membership.group is not None:
                group_name = existing_membership.group.name
            raise HTTPException(
                status_code=http.HTTPStatus.CONFLICT,
                detail=(
                    "Your account has been revoked access to "
                    f"{group_name}, please contact support to access."
                ),
            )
        if existing_membership.approval_status != ApprovalStatusEnum.REJECTED:
            raise HTTPException(
                status_code=http.HTTPStatus.CONFLICT,
                detail=f"User {user.access_token.sub} already has a membership for {group_id}",
            )
        membership = existing_membership
        new_approval_status = (
            ApprovalStatusEnum.APPROVED
            if bundle_info.group_auto_approve else
            ApprovalStatusEnum.PENDING
        )
        request_reason = None if bundle_info.group_auto_approve else request_data.request_reason
        membership.sqlmodel_update({
            "approval_status": new_approval_status,
            "rejection_reason": None,
            "request_reason": request_reason,
            "requested_at": request_time,
            "updated_by": None,
            "updated_at": request_time,
        })
        membership.save(session=db_session, commit=False)
        logger.info("Re-requested group membership for %s(%s)", group_id, user.access_token.sub)
    else:
        group = BiocommonsGroup.get_by_id(group_id, db_session)
        if bundle_info.group_auto_approve:
            membership = GroupMembership(
                group=group,
                user=db_user,
                approval_status=ApprovalStatusEnum.APPROVED,
                updated_by=None,
                request_reason=None,
                requested_at=request_time,
            )
            logger.info("Auto-approved group membership for %s(%s)", group_id, user.access_token.sub)
        else:
            membership = GroupMembership(
                group=group,
                user=db_user,
                approval_status=ApprovalStatusEnum.PENDING,
                updated_by=None,
                requested_at=request_time,
                request_reason=request_data.request_reason,
            )
            logger.info("Requested group membership for %s(%s)", group_id, user.access_token.sub)
        membership.save(session=db_session, commit=False)

    if not bundle_info.group_auto_approve:
        logger.info("Queueing emails to group admins for approval")
        send_group_request_emails(user=user, membership=membership, auth0_client=auth0_client,
                                  db_session=db_session, settings=settings)

    if bundle_info.group_auto_approve:
        return GroupAccessRequestResult(
            group_id=group_id,
            status="approved",
            message=f"Group membership for {group_id} auto-approved.",
        )
    return GroupAccessRequestResult(
        group_id=group_id,
        status="pending",
        message=f"Group membership for {group_id} requested successfully.",
    )


def send_group_request_emails(user: SessionUser,
                              membership: GroupMembership,
                              auth0_client: Auth0Client,
                              db_session: Session,
                              settings: Settings) -> None:
    """
    Sends emails to group admins and the requester for a group membership request.
    """
    admin_contacts = get_group_admin_contacts(group=membership.group, auth0_client=auth0_client)
    try:
        requester_email, requester_full_name = get_requester_identity(
            auth0_client=auth0_client,
            user_id=user.access_token.sub,
            fallback_email=membership.user.email,
        )
    except Exception as exc:
        logger.warning(
            "Failed to fetch Auth0 user data for %s; using fallback values: %s",
            user.access_token.sub,
            exc,
        )
        requester_email = membership.user.email
        requester_full_name = requester_email or "Unknown user"
    for email, admin_first_name in admin_contacts:
        subject, body_html = compose_group_approval_email(
            admin_first_name=admin_first_name,
            bundle_name=membership.group.name,
            requester_full_name=requester_full_name,
            requester_email=requester_email or membership.user.email,
            request_reason=membership.request_reason,
            settings=settings,
        )
        enqueue_email(
            db_session,
            to_address=email,
            subject=subject,
            body_html=body_html,
            settings=settings,
        )
    if requester_email:
        requester_first_name = format_first_name(
            full_name=requester_full_name,
            given_name=None,
            fallback="there",
        )
        subject, body_html = compose_bundle_request_confirmation_email(
            first_name=requester_first_name,
            bundle_name=membership.group.name,
            request_reason=membership.request_reason,
            settings=settings,
        )
        enqueue_email(
            db_session,
            to_address=requester_email,
            subject=subject,
            body_html=body_html,
            settings=settings,
        )


@router.post("/groups/request")
def request_group_access(
        request_data: GroupAccessRequestData,
        request_time: Annotated[AwareDatetime, Depends(request_time)],
        user: Annotated[SessionUser, Depends(get_session_user)],
        db_user: Annotated[BiocommonsUser, Depends(get_db_user)],
        auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
        db_session: Annotated[Session, Depends(get_db_session)],
        settings: Annotated[Settings, Depends(get_settings)],
) -> GroupAccessRequestResponse:
    """
    Request access to one or more groups. Users can re-request access if their last
    request was rejected; otherwise the request is rejected if a membership
    already exists. All groups are validated before committing — if any group
    raises an error, the whole request fails.
    """
    has_sbp_request = any(item.group_id == GroupEnum.SBP.value for item in request_data.groups)
    if has_sbp_request:
        if not settings.sbp_enabled:
            raise HTTPException(
                status_code=http.HTTPStatus.FORBIDDEN,
                detail="SBP Workflow Execution bundle is currently unavailable.",
            )

        is_institution = asyncio.run(is_australian_research_institution_email(db_user.email))

        if not is_institution:
            raise HTTPException(
                status_code=http.HTTPStatus.FORBIDDEN,
                detail="Only Australian research institutions can request access to SBP Workflow Execution bundle",
            )

    results = []
    for requested_group in request_data.groups:
        result = _process_single_group_request(
            request_data=requested_group,
            request_time=request_time,
            user=user,
            db_user=db_user,
            auth0_client=auth0_client,
            db_session=db_session,
            settings=settings,
        )
        results.append(result)
    db_session.commit()
    return GroupAccessRequestResponse(results=results)


@router.get("/is-general-admin")
async def check_is_general_admin(
    user: Annotated[SessionUser, Depends(get_session_user)],
    db_user: Annotated[BiocommonsUser, Depends(get_db_user)],
    db_session: Annotated[Session, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Check if the current user has general admin privileges."""
    try:
        validated = user_is_general_admin(user, settings, db_user=db_user, db_session=db_session)
        if validated:
            return True
    except HTTPException:
        return False


@router.get("/all/pending",
            response_model=CombinedMembershipData)
async def get_all_pending(
    user: Annotated[SessionUser, Depends(get_session_user)],
    db_session: Annotated[Session, Depends(get_db_session)],
):
    """Get all pending platforms and groups."""
    platforms = PlatformMembership.get_by_user_id(user_id=user.access_token.sub,
                                                  approval_status=ApprovalStatusEnum.PENDING,
                                                  session=db_session)
    groups = GroupMembership.get_by_user_id(user_id=user.access_token.sub,
                                             approval_status=ApprovalStatusEnum.PENDING,
                                             session=db_session)
    return {"platforms": platforms, "groups": groups}


@router.post(
    "/profile/username/update",
    responses={
        200: {"model": Auth0UserData},
        400: {"model": FieldErrorResponse},
    },
)
async def update_username(
    username: Annotated[BiocommonsUsername, Body(embed=True)],
    db_user: Annotated[BiocommonsUser, require_account_permission(AccountActions.CHANGE_USERNAME)],
    db_session: Annotated[Session, Depends(get_db_session)],
    auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    response: Response,
):
    """Update the username of the current user."""
    # Serialize username changes with account migration.
    db_session.refresh(db_user, with_for_update=True)

    # Update database first, commit after Auth0 update succeeds
    try:
        db_user.update_username(username, updated_by=db_user, session=db_session, commit=False)
        db_session.flush()
    except (ValueError, IntegrityError):
        db_session.rollback()
        response.status_code = 400
        field_errors = [FieldError(field="username", message="Username is already taken")]
        return FieldErrorResponse(
            message="Username is already taken",
            field_errors=field_errors
        )

    is_aaf = db_user.account_type == BiocommonsUserAccountType.AAF
    stores_username_in_metadata = is_aaf or db_user.id.startswith("oidc|AAF|")
    connection = settings.auth0_db_connection
    try:
        has_db_identity = True
        if is_aaf:
            auth0_user = auth0_client.get_user(user_id=db_user.id)
            has_db_identity = any(
                identity.provider == "auth0" and identity.connection == connection
                for identity in auth0_user.identities
            )
        update_data = UpdateUserData(
            username=username if has_db_identity else None,
            connection=connection if has_db_identity else None,
            app_metadata=(
                BiocommonsAppMetadataUpdate(username=username)
                if stores_username_in_metadata else None
            ),
        )
        resp = auth0_client.update_user(user_id=db_user.id, update_data=update_data)
    except (HTTPStatusError, ValueError) as exc:
        db_session.rollback()
        error = exc if isinstance(exc, HTTPStatusError) else exc.__cause__
        if not isinstance(error, HTTPStatusError):
            raise

        logger.error(f"Error updating username in Auth0: {error}")
        response.status_code = 400
        if error.response.status_code == 409:
            field_errors = [FieldError(field="username", message="Username is already taken")]
            return FieldErrorResponse(
                message="Username is already taken",
                field_errors=field_errors
            )
        if error.response.status_code == 400:
            error_details = error.response.json()
            return FieldErrorResponse(
                message=error_details.get("message", "Invalid username")
            )
        if error.response.status_code in (401, 403):
            return FieldErrorResponse(
                message="You do not have permission to update your username. Please try logging in again."
            )
        return FieldErrorResponse(message="Unknown error.")

    db_session.commit()
    if stores_username_in_metadata:
        return resp.model_copy(update={"username": username})
    return resp


class NameUpdateRequest(BaseModel):
    """Request model for updating user's name."""
    first_name: BiocommonsFirstName
    last_name: BiocommonsLastName


@router.post("/profile/name/update",
             response_model=Auth0UserData,
             dependencies=[require_account_permission(AccountActions.CHANGE_NAME)])
async def update_name(
    payload: Annotated[NameUpdateRequest, Body()],
    user: Annotated[SessionUser, Depends(get_session_user)],
    auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
):
    """Update the current user's first and last name.

    The permission check blocks edits for AAF accounts because the federation
    manages their names. Auth0 accounts with a database primary identity use
    the standard Auth0 name fields.

    If a migrated Auth0 account retains an AAF primary identity, its root name
    fields are read-only. Save the name in ``user_metadata.profile_name`` so
    ``/me/profile`` can display it.
    """
    # Update picture with Auth0 avatar using initials (ASCII only)
    first_initial = next((c.lower() for c in payload.first_name if c.isascii() and c.isalpha()), None)
    last_initial = next((c.lower() for c in payload.last_name if c.isascii() and c.isalpha()), None)
    picture = None
    if first_initial and last_initial:
        initials = f"{first_initial}{last_initial}"
        picture = HttpUrl(f"https://ui-avatars.com/api/?name={initials}&background=random")
    profile_name = ProfileNameOverride(
        name=f"{payload.first_name} {payload.last_name}",
        given_name=payload.first_name,
        family_name=payload.last_name,
        picture=picture,
    )
    name_fields = profile_name.model_dump(exclude_none=True)

    user_id = user.access_token.sub
    try:
        if user_id.startswith("oidc|AAF|"):
            # Auth0 keeps the AAF primary identity's root attributes read-only.
            auth0_user = auth0_client.update_user(
                user_id=user_id,
                update_data=UpdateUserData(
                    user_metadata=BiocommonsUserMetadata(profile_name=profile_name),
                ),
            )
            return auth0_user.model_copy(update=name_fields)
        return auth0_client.update_user(user_id=user_id, update_data=UpdateUserData(**name_fields))
    except (HTTPStatusError, ValueError) as exc:
        logger.error(f"Error updating name: {exc}")
        error = exc if isinstance(exc, HTTPStatusError) else exc.__cause__
        if isinstance(error, HTTPStatusError) and error.response.status_code in (401, 403):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to update your name. Please try logging in again."
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to update name."
        )


@router.get("/profile/email/check-availability", response_model=AvailabilityResponse)
async def check_profile_email_availability(
    email: Annotated[BiocommonsEmail, Query()],
    db_user: Annotated[BiocommonsUser, Depends(get_db_user_or_404)],
    db_session: Annotated[Session, Depends(get_db_session)],
):
    """Check an email before choosing an email-change or migration flow."""
    if not is_email_available_for_change(
        email, current_user_id=db_user.id, session=db_session,
    ):
        return AvailabilityResponse(
            available=False,
            field_errors=[FieldError(field="email", message="Email is already in use by another user")],
        )
    return AvailabilityResponse(available=True)


@router.post(
    "/profile/email/update",
    responses={
        200: {"model": dict},
        400: {"model": FieldErrorResponse},
    },
    dependencies=[require_account_permission(AccountActions.CHANGE_EMAIL)]
)
async def update_email(
    payload: Annotated[EmailChangeRequest, Body()],
    user: Annotated[SessionUser, Depends(get_session_user)],
    db_session: Annotated[Session, Depends(get_db_session)],
    email_service: Annotated[EmailService, Depends(get_email_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    response: Response,
):
    """Start an email change by sending an OTP to the requested address."""
    if not is_email_available_for_change(
        payload.email, current_user_id=user.access_token.sub, session=db_session,
    ):
        response.status_code = 400
        field_errors = [FieldError(field="email", message="Email is already in use by another user")]
        return FieldErrorResponse(
            message="Email is already in use by another user",
            field_errors=field_errors
        )
    now = datetime.now(timezone.utc)
    # Clear existing OTPs
    EmailChangeOtp.clear_user_otps(user_id=user.access_token.sub, session=db_session)
    db_session.commit()

    otp = OneTimePassword.generate()
    otp_entry = EmailChangeOtp(
        user_id=user.access_token.sub,
        target_email=payload.email,
        otp_hash=otp.hash,
        created_at=now,
        expires_at=now + timedelta(minutes=OTP_EXPIRATION_MINUTES),
        window_start=now,
    )
    db_session.add(otp_entry)
    db_session.commit()

    email_service.send_email_change_otp(
        code=otp.code,
        target_email=payload.email,
        expiration_minutes=OTP_EXPIRATION_MINUTES,
        settings=settings
    )

    return {"message": "OTP sent to the requested email address."}


@router.post("/profile/email/continue",
             response_model=Auth0UserData,
             dependencies=[require_account_permission(AccountActions.CHANGE_EMAIL)])
async def continue_email_update(
    payload: Annotated[EmailChangeContinueRequest, Body()],
    user: Annotated[SessionUser, Depends(get_session_user)],
    db_user: Annotated[BiocommonsUser, Depends(get_db_user)],
    db_session: Annotated[Session, Depends(get_db_session)],
    auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """Complete an email change by validating the OTP and updating Auth0."""
    now = datetime.now(timezone.utc)
    otp_entry = EmailChangeOtp.verify_for_user(
        db_session, user_id=user.access_token.sub, code=payload.otp, now=now,
    )

    check_email_conflict(
        current_user_id=user.access_token.sub,
        new_email=otp_entry.target_email,
        session=db_session,
    )

    update_data = UpdateUserData(
        email=otp_entry.target_email,
        email_verified=True,
        connection=settings.auth0_db_connection,
    )
    resp = auth0_client.update_user(user_id=user.access_token.sub, update_data=update_data)
    if db_user.id.startswith("oidc|AAF|"):
        # The response still describes the AAF primary identity's email.
        resp = resp.model_copy(update={"email": update_data.email, "email_verified": True})
    otp_entry.consume(db_session)

    db_user.update_email(
        new_email=resp.email,
        verified=resp.email_verified,
        updated_by=db_user,
        session=db_session, commit=True
    )

    await _revoke_sbp_if_non_institutional(
        user_id=user.access_token.sub,
        new_email=resp.email,
        auth0_client=auth0_client,
        db_session=db_session,
    )
    return resp


async def _revoke_sbp_if_non_institutional(
    *,
    user_id: str,
    new_email: str,
    auth0_client: Auth0Client,
    db_session: Session,
) -> None:
    """
    Access to the SBP Workflow Execution bundle requires affiliation with an
    Australian research institution. When a user changes their email, revoke an
    existing approved SBP bundle (and its backing Auth0 role) if the new address
    is no longer institutional.

    Only revokes on a *definitive* non-institutional answer from the upstream
    validator: an indeterminate result (e.g. upstream outage) is logged and left
    untouched rather than wrongly stripping a user's access.
    """
    sbp_membership = GroupMembership.get_by_user_id_and_group_id(
        user_id=user_id,
        group_id=GroupEnum.SBP.value,
        session=db_session,
    )
    if (
        sbp_membership is None
        or sbp_membership.approval_status != ApprovalStatusEnum.APPROVED
    ):
        return

    is_institution = await check_australian_research_institution_email(new_email)
    if is_institution is None:
        logger.warning(
            f"Could not validate institution status for {user_id} after email "
            f"change; leaving SBP bundle untouched."
        )
        return
    if is_institution:
        return

    logger.info(
        f"Revoking SBP bundle for user {user_id}: email changed to a "
        f"non-institutional address."
    )
    sbp_membership.revoke(
        auth0_client=auth0_client,
        reason="Email changed to a non-Australian institutional address.",
        # Automatic, system-triggered revocation — not a deliberate user action.
        updated_by=None,
        session=db_session,
        commit=True,
    )


@router.post(
    "/profile/password/update",
    responses={
        200: {"model": dict},
        400: {"model": FieldErrorResponse},
    },
)
async def change_password(
    payload: PasswordChangeRequest,
    db_user: Annotated[BiocommonsUser, require_account_permission(AccountActions.CHANGE_PASSWORD)],
    session_user: Annotated[SessionUser, Depends(get_session_user)],
    settings: Annotated[Settings, Depends(get_settings)],
    auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
    response: Response,
):
    """Allow a logged-in user to change their password."""
    connection = settings.auth0_db_connection
    auth0_user = await get_user_data(session_user, settings)

    if not any(identity.connection == connection for identity in auth0_user.identities):
        response.status_code = 400
        return FieldErrorResponse(
            message="Password changes are not supported for this account."
        )

    # A linked database identity can keep an AAF primary ID and its old email.
    identifier = db_user.email if db_user.id.startswith("oidc|AAF|") else auth0_user.email
    current_password_ok = auth0_client.check_user_password(identifier, password=payload.current_password, settings=settings)
    if not current_password_ok:
        response.status_code = 400
        field_errors = [FieldError(field="currentPassword", message="Current password is incorrect")]
        return FieldErrorResponse(
            message="Current password is incorrect",
            field_errors=field_errors
        )

    try:
        update_data = UpdateUserData(password=payload.new_password, connection=connection)
        auth0_client.update_user(user_id=auth0_user.user_id, update_data=update_data)
        return {"message": "Password updated successfully"}
    except HTTPStatusError as e:
        logger.error(f"Error updating password: {e}")
        response.status_code = 400
        return FieldErrorResponse(
            message="Failed to update password"
        )


@router.post("/profile/delete")
def delete_own_account(
    session_user: Annotated[SessionUser, Depends(get_session_user)],
    db_user: Annotated[BiocommonsUser, Depends(get_db_user)],
    db_session: Annotated[Session, Depends(get_db_session)],
    auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
):
    """
    Allow a logged-in user to delete their own account.
    Soft-delete the user, marking them as deleted in the database, blocking
    access in Auth0, and preserving memberships (in case of restoration).
    """
    user_id = session_user.access_token.sub
    logger.info(f"User {user_id} is deleting their own account")

    db_user.soft_delete(
        deleted_by=db_user,
        reason="User self-deletion",
        session=db_session,
        auth0_client=auth0_client,
    )

    return {"message": "Account deleted successfully."}


class MigratePasswordRequest(BaseModel):
    """
    POST data when triggering password change as part of legacy user migration.
    """
    session_token: str
    client_id: str


class ResendVerificationEmailRequest(BaseModel):
    """
    POST data for resending the email verification link to an unverified user.
    """

    session_token: Annotated[str, Field(min_length=1)]
    recaptcha_token: Annotated[str, Field(min_length=1)]


@router.post(
    "/migration/update-password",
)
def migrate_password(data: MigratePasswordRequest,
                     settings: Annotated[Settings, Depends(get_settings)],
                     auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],):
    """
    Trigger password change as part of legacy user migration. Requires
    a signed session token generated by Auth0
    """
    # Will raise if token is invalid
    payload = verify_action_token(data.session_token, settings=settings)
    try:
        user_id = payload["sub"]
        email = payload["email"]
    except KeyError as e:
        raise HTTPException(status_code=400, detail=f"Invalid session token: {e}")
    logger.info(f"Initiating password change for user {user_id}")
    auth0_client.trigger_password_change(user_email=email, client_id=data.client_id, settings=settings)
    return {"message": "Password change initiated successfully"}


@router.post("/email-verification/resend")
def resend_verification_email(
    data: ResendVerificationEmailRequest,
    settings: Annotated[Settings, Depends(get_settings)],
    auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
):
    """
    Resend the Auth0 verification email for unverified users who arrive from
    the post-login redirect flow.
    """
    if not validate_recaptcha(data.recaptcha_token, settings):
        raise HTTPException(status_code=400, detail="Invalid recaptcha token, please try again")

    payload = verify_action_token(data.session_token, settings=settings)

    if payload.get("purpose") != "unverified_email_resend":
        raise HTTPException(status_code=400, detail="Invalid session token: wrong purpose")

    user_id = payload.get("user_id")
    if not user_id:
        raise HTTPException(status_code=400, detail="Invalid session token: missing user id")

    logger.info(f"Resending verification email for user {user_id}")
    auth0_client.resend_verification_email(user_id=user_id)
    return {"message": "Verification email sent successfully"}


@router.get("/migration/password-changed")
def finish_migrate_password(state: str,
                            session_token: str,
                            settings: Annotated[Settings, Depends(get_settings)],
                            auth0_client: Annotated[Auth0Client, Depends(get_auth0_client)],
                            db_session: Annotated[Session, Depends(get_db_session)],):
    """
    Complete the migration process. This should be called by Auth0 when a user
    starts the actual password change, and clears their user_needs_migration flag.
    """
    # Will raise if token is invalid
    payload = verify_action_token(session_token, settings=settings)
    try:
        user_id = payload["sub"]
    except KeyError as e:
        raise HTTPException(status_code=400, detail=f"Invalid session token: {e}")
    # NOTE: due to the way the update user endpoint works (app_metadata is merged, not replaced),
    #  this should not overwrite existing app_metadata
    updated_metadata = BiocommonsAppMetadataUpdate(user_needs_migration=False)
    logger.info(f"Updating app_metadata for user: {user_id}")
    auth0_client.update_user(user_id=user_id, update_data=UpdateUserData(app_metadata=updated_metadata))

    auth0_user = auth0_client.get_user(user_id)
    if auth0_user.email:
        first_name = format_first_name(
            full_name=auth0_user.name,
            given_name=auth0_user.given_name,
            fallback=auth0_user.email,
        )
        subject, body_html = compose_welcome_email(
            first_name=first_name,
            portal_url=settings.aai_portal_url,
        )
        enqueue_email(
            db_session,
            to_address=auth0_user.email,
            subject=subject,
            body_html=body_html,
            settings=settings,
        )
        db_session.commit()

    logger.info("Returning to Auth0")
    return RedirectResponse(url=f"{settings.auth0_custom_domain}/continue?state={state}")
