from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import (
    create_access_token,
    deserialize_permissions,
    generate_api_key,
    get_current_user,
    get_password_hash,
    hash_api_key,
    require_admin,
    serialize_permissions,
    verify_password,
)
from app.models.user import ServiceAccountModel, UserModel
from app.schemas.auth import (
    LoginRequest,
    PasswordChange,
    ServiceAccount,
    ServiceAccountCreate,
    ServiceAccountResponse,
    ServiceLoginRequest,
    Token,
    User,
    UserCreate,
    UserUpdate,
)

router = APIRouter(tags=["auth"])


def service_account_to_schema(account: ServiceAccountModel) -> ServiceAccount:
    return ServiceAccount(
        id=account.id,
        name=account.name,
        description=account.description,
        permissions=deserialize_permissions(account.permissions),
        is_active=account.is_active,
        created_at=account.created_at,
        last_used=account.last_used,
    )


@router.post("/api/auth/login", response_model=Token)
async def login(request: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(UserModel).where(UserModel.username == request.username))
    user = result.scalar_one_or_none()
    if not user or not verify_password(request.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")

    user.last_login = datetime.now(UTC)
    await db.commit()
    await db.refresh(user)

    access_token = create_access_token(data={"sub": user.username})
    return Token(
        access_token=access_token,
        token_type="bearer",
        user=User.model_validate(user),
        service_account=None,
    )


@router.post("/api/auth/service-login", response_model=Token)
async def service_login(request: ServiceLoginRequest, db: AsyncSession = Depends(get_db)):
    api_key_hash = hash_api_key(request.api_key)
    result = await db.execute(
        select(ServiceAccountModel).where(
            ServiceAccountModel.api_key_hash == api_key_hash,
            ServiceAccountModel.is_active.is_(True),
        )
    )
    account = result.scalar_one_or_none()
    if not account:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")

    account.last_used = datetime.now(UTC)
    await db.commit()
    await db.refresh(account)

    access_token = create_access_token(
        data={"sub": f"service:{account.name}", "type": "service_account"}
    )
    service_schema = service_account_to_schema(account)
    return Token(
        access_token=access_token,
        token_type="bearer",
        user=None,
        service_account=service_schema,
    )


@router.post("/api/auth/register", response_model=User)
async def register(
    user_data: UserCreate,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(UserModel).where(UserModel.username == user_data.username))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Username already registered")

    result = await db.execute(select(UserModel).where(UserModel.email == user_data.email))
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Email already registered")

    db_user = UserModel(
        username=user_data.username,
        email=user_data.email,
        hashed_password=get_password_hash(user_data.password),
        role=user_data.role,
    )
    db.add(db_user)
    await db.commit()
    await db.refresh(db_user)
    return User.model_validate(db_user)


@router.get("/api/auth/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/api/auth/change-password")
async def change_password(
    request: PasswordChange,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(UserModel).where(UserModel.id == current_user.id))
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if not verify_password(request.current_password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    user.hashed_password = get_password_hash(request.new_password)
    await db.commit()
    return {"status": "password_changed"}


@router.post("/api/auth/service-accounts", response_model=ServiceAccountResponse)
async def create_service_account(
    data: ServiceAccountCreate,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ServiceAccountModel).where(ServiceAccountModel.name == data.name)
    )
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Service account name already exists")

    api_key = generate_api_key()
    account = ServiceAccountModel(
        name=data.name,
        description=data.description,
        api_key_hash=hash_api_key(api_key),
        permissions=serialize_permissions(data.permissions),
        is_active=data.is_active,
    )
    db.add(account)
    await db.commit()
    await db.refresh(account)

    response = ServiceAccountResponse(
        **service_account_to_schema(account).model_dump(), api_key=api_key
    )
    return response


@router.get("/api/auth/service-accounts", response_model=list[ServiceAccount])
async def list_service_accounts(
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ServiceAccountModel).order_by(ServiceAccountModel.created_at.desc())
    )
    accounts = result.scalars().all()
    return [service_account_to_schema(account) for account in accounts]


@router.get("/api/auth/users", response_model=list[User])
async def list_users(
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
    skip: int = 0,
    limit: int = 50,
):
    result = await db.execute(select(UserModel).offset(skip).limit(limit).order_by(UserModel.id))
    users = result.scalars().all()
    return [User.model_validate(u) for u in users]


@router.patch("/api/auth/users/{user_id}", response_model=User)
async def update_user(
    user_id: int,
    update: UserUpdate,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(UserModel).where(UserModel.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if update.email is not None:
        user.email = update.email
    if update.role is not None:
        user.role = update.role
    if update.is_active is not None:
        user.is_active = update.is_active
    if update.password is not None:
        user.hashed_password = get_password_hash(update.password)
    await db.commit()
    await db.refresh(user)
    return User.model_validate(user)


@router.delete("/api/auth/users/{user_id}")
async def delete_user(
    user_id: int,
    current_user: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
):
    if current_user.id == user_id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    result = await db.execute(select(UserModel).where(UserModel.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    await db.delete(user)
    await db.commit()
    return {"status": "deleted"}
