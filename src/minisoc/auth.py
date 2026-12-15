from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from typing import Any

from .config import Settings
from .errors import AuthError, ConflictError, NotFoundError, ValidationError
from .util import iso_utc, utcnow

ROLES = ("admin", "analyst", "viewer")
ROLE_LABELS = {"admin": "Administrador", "analyst": "Analista", "viewer": "Lector"}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
SCRYPT_N, SCRYPT_R, SCRYPT_P = 16384, 8, 1

AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at TEXT NOT NULL
);
"""


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64e(salt)}${_b64e(derived)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = _b64d(salt_b64)
        expected = _b64d(hash_b64)
        derived = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected)
        )
        return hmac.compare_digest(derived, expected)
    except Exception:  # noqa: BLE001
        return False


_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


class AuthDB:
    def __init__(self, settings: Settings):
        self.settings = settings
        conn = self.connect()
        try:
            conn.executescript(AUTH_SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.settings.auth_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def create_user(self, username: str, password: str, role: str = "viewer") -> dict[str, Any]:
        username = (username or "").strip()
        if not USERNAME_RE.match(username):
            raise ValidationError(
                "Usuario inválido: usa de 3 a 32 caracteres [A-Za-z0-9_.-]"
            )
        if len(password or "") < 8:
            raise ValidationError("La contraseña debe tener al menos 8 caracteres")
        if role not in ROLES:
            raise ValidationError(f"Rol inválido. Usa: {', '.join(ROLES)}")
        conn = self.connect()
        try:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if exists:
                raise ConflictError("El usuario ya existe")
            cursor = conn.execute(
                "INSERT INTO users(username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (username, hash_password(password), role, iso_utc(utcnow())),
            )
            conn.commit()
            return self.get_user_by_id(int(cursor.lastrowid), conn=conn)
        finally:
            conn.close()

    def _user_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        user = dict(row)
        user["role_label"] = ROLE_LABELS.get(user["role"], user["role"])
        return user

    def get_user_by_id(
        self, user_id: int, conn: sqlite3.Connection | None = None
    ) -> dict[str, Any]:
        own = conn is None
        conn = conn or self.connect()
        try:
            row = conn.execute(
                "SELECT id, username, role, created_at FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if not row:
                raise NotFoundError("Usuario no encontrado")
            return self._user_dict(row)
        finally:
            if own:
                conn.close()

    def get_user(self, username: str) -> dict[str, Any] | None:
        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT id, username, role, created_at FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            return self._user_dict(row) if row else None
        finally:
            conn.close()

    def list_users(self) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            rows = conn.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY username ASC"
            ).fetchall()
            return [self._user_dict(r) for r in rows]
        finally:
            conn.close()

    def count_users(self) -> int:
        conn = self.connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        finally:
            conn.close()

    def verify_credentials(self, username: str, password: str) -> dict[str, Any] | None:
        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        finally:
            conn.close()
        if not row:
            verify_password(password, _DUMMY_HASH)
            return None
        if not verify_password(password, row["password_hash"]):
            return None
        return self._user_dict(
            {
                "id": row["id"],
                "username": row["username"],
                "role": row["role"],
                "created_at": row["created_at"],
            }
        )

    def set_password(self, username: str, password: str) -> None:
        if len(password or "") < 8:
            raise ValidationError("La contraseña debe tener al menos 8 caracteres")
        conn = self.connect()
        try:
            cursor = conn.execute(
                "UPDATE users SET password_hash = ? WHERE username = ?",
                (hash_password(password), username),
            )
            if cursor.rowcount == 0:
                raise NotFoundError("Usuario no encontrado")
            conn.commit()
        finally:
            conn.close()

    def set_role(self, username: str, role: str) -> dict[str, Any]:
        if role not in ROLES:
            raise ValidationError(f"Rol inválido. Usa: {', '.join(ROLES)}")
        conn = self.connect()
        try:
            cursor = conn.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
            if cursor.rowcount == 0:
                raise NotFoundError("Usuario no encontrado")
            conn.commit()
        finally:
            conn.close()
        user = self.get_user(username)
        assert user is not None
        return user

    def delete_user(self, username: str) -> None:
        conn = self.connect()
        try:
            cursor = conn.execute("DELETE FROM users WHERE username = ?", (username,))
            if cursor.rowcount == 0:
                raise NotFoundError("Usuario no encontrado")
            conn.commit()
        finally:
            conn.close()


# ---------- sesiones firmadas ----------


def sign_session(secret: str, username: str, hours: int = 12) -> str:
    payload = {"u": username, "exp": int(time.time()) + int(hours * 3600)}
    body = _b64e(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64e(signature)}"


def verify_session(secret: str, token: str | None) -> str | None:
    if not token or "." not in token:
        return None
    body, sig = token.split(".", 1)
    expected = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    try:
        provided = _b64d(sig)
    except Exception:  # noqa: BLE001
        return None
    if not hmac.compare_digest(expected, provided):
        return None
    try:
        payload = json.loads(_b64d(body).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(payload, dict):
        return None
    if int(payload.get("exp") or 0) < int(time.time()):
        return None
    username = payload.get("u")
    return str(username) if username else None


def authenticate_or_raise(auth: AuthDB, username: str, password: str) -> dict[str, Any]:
    user = auth.verify_credentials(username, password)
    if not user:
        raise AuthError("Usuario o contraseña incorrectos")
    return user
