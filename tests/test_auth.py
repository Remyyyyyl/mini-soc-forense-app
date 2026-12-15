from __future__ import annotations

import time

import pytest

from minisoc.auth import (
    AuthDB,
    hash_password,
    sign_session,
    verify_password,
    verify_session,
)
from minisoc.errors import ConflictError, NotFoundError, ValidationError


def test_password_hashing():
    hashed = hash_password("contraseña-segura-123")
    assert hashed.startswith("scrypt$")
    assert "contraseña" not in hashed
    assert verify_password("contraseña-segura-123", hashed) is True
    assert verify_password("otra-cosa", hashed) is False
    assert verify_password("x", "basura") is False


def test_users_and_roles(auth: AuthDB):
    assert auth.count_users() == 0
    user = auth.create_user("analista", "password-larga", "analyst")
    assert user["role"] == "analyst"
    assert "password_hash" not in user
    assert auth.verify_credentials("analista", "password-larga")["username"] == "analista"
    assert auth.verify_credentials("analista", "mala") is None
    assert auth.verify_credentials("noexiste", "password-larga") is None
    with pytest.raises(ConflictError):
        auth.create_user("analista", "password-larga", "viewer")
    with pytest.raises(ValidationError):
        auth.create_user("ab", "password-larga")
    with pytest.raises(ValidationError):
        auth.create_user("valido", "corta")
    with pytest.raises(ValidationError):
        auth.create_user("valido2", "password-larga", "superadmin")
    auth.set_role("analista", "admin")
    assert auth.get_user("analista")["role"] == "admin"
    auth.set_password("analista", "nueva-password")
    assert auth.verify_credentials("analista", "nueva-password") is not None
    auth.delete_user("analista")
    assert auth.count_users() == 0
    with pytest.raises(NotFoundError):
        auth.set_password("fantasma", "password-larga")


def test_sessions():
    token = sign_session("secreto", "alice", hours=1)
    assert verify_session("secreto", token) == "alice"
    assert verify_session("otro-secreto", token) is None
    assert verify_session("secreto", token + "x") is None
    assert verify_session("secreto", None) is None
    assert verify_session("secreto", "sin-punto") is None
    expired = sign_session("secreto", "alice", hours=-1)
    assert verify_session("secreto", expired) is None
    assert int(time.time()) > 0
