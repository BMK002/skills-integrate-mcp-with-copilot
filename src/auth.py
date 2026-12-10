import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
from pathlib import Path
from threading import RLock
from typing import Any

from fastapi import HTTPException, status

PASSWORD_ITERATIONS = 310_000
PASSWORD_MIN_LENGTH = 12
SESSION_TTL_SECONDS = 8 * 60 * 60

ROLE_PERMISSIONS = {
    "owner": frozenset({"manage_roles", "manage_participants"}),
    "leader": frozenset({"manage_participants"}),
    "moderator": frozenset({"manage_participants"}),
}
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthStore:
    def __init__(self, file_path: Path | None = None):
        default_path = Path(__file__).with_name("auth_data.json")
        self.file_path = Path(
            os.environ.get("ACTIVITY_AUTH_FILE", default_path)
            if file_path is None
            else file_path
        )
        self._lock = RLock()
        self._sessions: dict[str, tuple[str, float]] = {}
        self._data = self._load()

    @property
    def is_configured(self) -> bool:
        with self._lock:
            return bool(self._data["users"])

    def _load(self) -> dict[str, Any]:
        if not self.file_path.exists():
            return {"users": {}, "activity_roles": {}}

        try:
            data = json.loads(self.file_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise RuntimeError(f"Unable to read auth data file: {self.file_path}") from error

        if (
            not isinstance(data, dict)
            or not isinstance(data.get("users"), dict)
            or not isinstance(data.get("activity_roles"), dict)
        ):
            raise RuntimeError(f"Invalid auth data file: {self.file_path}")
        if any(
            not isinstance(credentials, dict)
            or not isinstance(credentials.get("salt"), str)
            or not isinstance(credentials.get("password_hash"), str)
            for credentials in data["users"].values()
        ):
            raise RuntimeError(f"Invalid user credentials in auth data file: {self.file_path}")
        if any(
            not isinstance(roles, dict)
            or any(
                not isinstance(role, str) or role not in ROLE_PERMISSIONS
                for role in roles.values()
            )
            for roles in data["activity_roles"].values()
        ):
            raise RuntimeError(f"Invalid activity roles in auth data file: {self.file_path}")
        return data

    def _save(self) -> None:
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.file_path.parent,
                prefix=".auth-",
                delete=False,
            ) as file:
                temp_path = Path(file.name)
                json.dump(self._data, file, indent=2)
                file.write("\n")
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, self.file_path)
        finally:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink()

    @staticmethod
    def _normalize_email(email: str) -> str:
        normalized = email.strip().lower()
        if not EMAIL_PATTERN.fullmatch(normalized):
            raise ValueError("Enter a valid email address.")
        return normalized

    @staticmethod
    def _hash_password(password: str, salt: bytes | None = None) -> dict[str, str]:
        salt = salt or secrets.token_bytes(16)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
        )
        return {
            "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
            "password_hash": base64.urlsafe_b64encode(password_hash).decode("ascii"),
        }

    @staticmethod
    def _password_matches(password: str, saved_hash: dict[str, str]) -> bool:
        try:
            salt = base64.urlsafe_b64decode(saved_hash["salt"])
            expected = base64.urlsafe_b64decode(saved_hash["password_hash"])
        except (KeyError, ValueError, binascii.Error):
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
        )
        return hmac.compare_digest(actual, expected)

    def bootstrap_owner(self, email: str, password: str, activity_names: list[str]) -> None:
        email = self._normalize_email(email)
        if len(password) < PASSWORD_MIN_LENGTH:
            raise ValueError(f"Passwords must be at least {PASSWORD_MIN_LENGTH} characters.")

        with self._lock:
            changed = False
            if email not in self._data["users"]:
                self._data["users"][email] = self._hash_password(password)
                changed = True

            for activity_name in activity_names:
                roles = self._data["activity_roles"].setdefault(activity_name, {})
                if not any(role == "owner" for role in roles.values()):
                    roles[email] = "owner"
                    changed = True

            if changed:
                self._save()

    def login(self, email: str, password: str) -> str:
        if not self.is_configured:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication is not configured. Set bootstrap credentials and restart.",
            )

        try:
            email = self._normalize_email(email)
        except ValueError:
            email = ""

        with self._lock:
            saved_hash = self._data["users"].get(email)
            if saved_hash is None or not self._password_matches(password, saved_hash):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid email or password.",
                )

            now = time.monotonic()
            self._sessions = {
                session_token: session
                for session_token, session in self._sessions.items()
                if session[1] > now
            }
            token = secrets.token_urlsafe(32)
            self._sessions[token] = (email, now + SESSION_TTL_SECONDS)
            return token

    def authenticate(self, authorization: str | None) -> str:
        scheme, separator, token = (authorization or "").partition(" ")
        if not separator or scheme.lower() != "bearer" or not token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sign in to perform this action.",
            )

        with self._lock:
            session = self._sessions.get(token)
            if session is None or session[1] <= time.monotonic():
                self._sessions.pop(token, None)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Your session has expired. Sign in again.",
                )
            return session[0]

    def logout(self, authorization: str | None) -> None:
        scheme, separator, token = (authorization or "").partition(" ")
        if separator and scheme.lower() == "bearer":
            with self._lock:
                self._sessions.pop(token, None)

    def activity_role(self, activity_name: str, email: str) -> str | None:
        with self._lock:
            return self._data["activity_roles"].get(activity_name, {}).get(email)

    def user_roles(self, email: str) -> dict[str, str]:
        with self._lock:
            return {
                activity_name: role
                for activity_name, roles in self._data["activity_roles"].items()
                if (role := roles.get(email)) is not None
            }

    def has_permission(self, activity_name: str, email: str, permission: str) -> bool:
        role = self.activity_role(activity_name, email)
        return role is not None and permission in ROLE_PERMISSIONS.get(role, frozenset())

    def activity_roles(self, activity_name: str) -> dict[str, str]:
        with self._lock:
            return dict(self._data["activity_roles"].get(activity_name, {}))

    def assign_role(
        self, activity_name: str, email: str, role: str, password: str | None = None
    ) -> None:
        email = self._normalize_email(email)
        if role not in ROLE_PERMISSIONS:
            raise ValueError("Choose owner, leader, or moderator.")

        with self._lock:
            existing_user = email in self._data["users"]
            if existing_user and password:
                raise ValueError("That account already exists; leave the password blank.")
            if not existing_user:
                if not password or len(password) < PASSWORD_MIN_LENGTH:
                    raise ValueError(
                        f"New accounts need a password of at least {PASSWORD_MIN_LENGTH} characters."
                    )
                self._data["users"][email] = self._hash_password(password)

            roles = self._data["activity_roles"].setdefault(activity_name, {})
            if roles.get(email) == "owner" and role != "owner":
                owner_count = sum(existing_role == "owner" for existing_role in roles.values())
                if owner_count <= 1:
                    raise ValueError("An activity must keep at least one owner.")
            roles[email] = role
            self._save()

    def remove_role(self, activity_name: str, email: str) -> None:
        email = self._normalize_email(email)
        with self._lock:
            roles = self._data["activity_roles"].get(activity_name, {})
            if email not in roles:
                raise KeyError(email)
            if roles[email] == "owner":
                owner_count = sum(role == "owner" for role in roles.values())
                if owner_count <= 1:
                    raise ValueError("An activity must keep at least one owner.")
            del roles[email]
            if not roles:
                self._data["activity_roles"].pop(activity_name, None)
            self._save()
