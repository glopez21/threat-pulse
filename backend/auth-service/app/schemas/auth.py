from datetime import datetime
from typing import Optional, List

from pydantic import BaseModel, EmailStr, ConfigDict


class User(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool = True
    created_at: Optional[datetime] = None
    last_login: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "analyst"


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None


class ServiceAccount(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    permissions: List[str] = []
    is_active: bool = True
    created_at: Optional[datetime] = None
    last_used: Optional[datetime] = None


class ServiceAccountResponse(ServiceAccount):
    api_key: Optional[str] = None


class ServiceAccountCreate(BaseModel):
    name: str
    description: Optional[str] = None
    permissions: List[str] = []
    is_active: bool = True


class ServiceLoginRequest(BaseModel):
    api_key: str
    service_name: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    password: str


class Token(BaseModel):
    access_token: str
    token_type: str
    user: Optional[User] = None
    service_account: Optional[ServiceAccount] = None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class AgentRegisterRequest(BaseModel):
    name: str


class AgentResponse(BaseModel):
    id: int
    name: str
    service_account_id: int
    created_by: int
    status: str = "pending"
    last_seen: Optional[datetime] = None
    created_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class AgentRegisterResponse(BaseModel):
    agent: AgentResponse
    api_key: str
    token: str
    command: str
