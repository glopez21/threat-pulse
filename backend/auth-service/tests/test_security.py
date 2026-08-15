"""Tests for auth-service security utilities."""

from datetime import timedelta

import pytest
from jose import jwt

from app.core.config import settings
from app.core.security import (
    get_password_hash,
    verify_password,
    hash_api_key,
    verify_api_key,
    generate_api_key,
    create_access_token,
    serialize_permissions,
    deserialize_permissions,
)

JWT_SECRET = settings.jwt_secret
JWT_ALGORITHM = settings.jwt_algorithm


class TestPasswordHashing:
    def test_hash_and_verify(self):
        password = "test-password-123!"
        hashed = get_password_hash(password)
        assert hashed != password
        assert verify_password(password, hashed) is True

    def test_wrong_password(self):
        hashed = get_password_hash("correct")
        assert verify_password("wrong", hashed) is False

    def test_empty_password(self):
        hashed = get_password_hash("")
        assert verify_password("", hashed) is True


class TestApiKey:
    def test_generate_and_hash(self):
        key = generate_api_key()
        assert len(key) > 20
        hashed = hash_api_key(key)
        assert hashed != key

    def test_verify_api_key(self):
        key = generate_api_key()
        hashed = hash_api_key(key)
        assert verify_api_key(key, hashed) is True

    def test_verify_wrong_key(self):
        key = generate_api_key()
        hashed = hash_api_key(key)
        assert verify_api_key("wrong-key", hashed) is False

    def test_generates_unique_keys(self):
        keys = {generate_api_key() for _ in range(100)}
        assert len(keys) == 100


class TestPermissions:
    def test_serialize_single(self):
        assert serialize_permissions(["read"]) == "read"

    def test_serialize_multiple(self):
        result = serialize_permissions(["read", "write", "delete"])
        assert result == "delete,read,write"

    def test_serialize_empty(self):
        assert serialize_permissions([]) == ""
        assert serialize_permissions(None) == ""

    def test_serialize_deduplicates(self):
        result = serialize_permissions(["read", "read", "write"])
        assert result == "read,write"

    def test_deserialize(self):
        assert deserialize_permissions("read,write") == ["read", "write"]

    def test_deserialize_empty(self):
        assert deserialize_permissions("") == []
        assert deserialize_permissions(None) == []

    def test_roundtrip(self):
        perms = ["read", "write", "admin"]
        assert deserialize_permissions(serialize_permissions(perms)) == ["admin", "read", "write"]


class TestJWT:
    def test_create_access_token(self):
        token = create_access_token({"sub": "testuser"})
        assert token is not None
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        assert payload["sub"] == "testuser"

    def test_token_with_expiry(self):
        token = create_access_token({"sub": "test"}, expires_delta=timedelta(hours=1))
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        assert payload["sub"] == "test"
        assert "exp" in payload

    def test_token_type(self):
        token = create_access_token({"sub": "service:agent-test", "type": "service_account"})
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        assert payload["type"] == "service_account"

    def test_rejects_wrong_secret(self):
        token = create_access_token({"sub": "testuser"})
        with pytest.raises(Exception):
            jwt.decode(token, "wrong-secret", algorithms=[JWT_ALGORITHM])
