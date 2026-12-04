"""Passwords (Argon2id), session tokens, TOTP seeds (AES-GCM at rest) and the password policy."""

import hashlib
import hmac
import os
import secrets
import string
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import get_settings

_ph = PasswordHasher()  # Argon2id, library defaults (RFC 9106 low-memory profile)
_DUMMY_HASH = _ph.hash("not-a-real-password-used-for-timing")

PASSWORD_MIN_LENGTH = 12
_COMMON = {
    "password", "password123", "passw0rd", "123456789012", "qwertyuiop", "welcome123", "letmein123",
    "admin12345678", "changeme1234", "cybersentinel", "p@ssw0rd1234",
}


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Constant work whether or not the user exists (pass None for unknown users)."""
    try:
        return _ph.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_problems(password: str, username: str) -> list[str]:
    problems = []
    if len(password) < PASSWORD_MIN_LENGTH:
        problems.append(f"at least {PASSWORD_MIN_LENGTH} characters")
    if len(password) > 256:
        problems.append("at most 256 characters")
    classes = sum(
        any(c in group for c in password)
        for group in (string.ascii_lowercase, string.ascii_uppercase, string.digits, string.punctuation + " ")
    )
    if classes < 3:
        problems.append("at least three of: lower case, upper case, digits, symbols")
    lowered = password.lower()
    if username and username.lower() in lowered:
        problems.append("must not contain the username")
    if lowered in _COMMON:
        problems.append("too common")
    return problems


def generate_temporary_password() -> str:
    # 20 characters from four classes; always meets the policy.
    alphabet = string.ascii_letters + string.digits + "-_.!@#%"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(20))
        if not password_problems(pw, ""):
            return pw


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> bytes:
    return hmac.new(get_settings().secret_key_bytes(), token.encode(), hashlib.sha256).digest()


def _aead() -> AESGCM:
    key = hashlib.sha256(b"cs-totp-v1|" + get_settings().secret_key_bytes()).digest()
    return AESGCM(key)


def encrypt_totp_secret(secret: str, user_id: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + _aead().encrypt(nonce, secret.encode(), user_id.encode())


def decrypt_totp_secret(blob: bytes, user_id: str) -> str:
    return _aead().decrypt(blob[:12], blob[12:], user_id.encode()).decode()


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=get_settings().mfa_issuer)


def verify_totp(secret: str, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """Return the matched 30 s time step, or None. Accepts one step of clock drift and rejects
    a step at or before ``last_step`` so a code cannot be replayed."""
    code = code.strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    totp = pyotp.TOTP(secret)
    now = time.time() if now is None else now
    current = int(now // 30)
    for step in (current - 1, current, current + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None
