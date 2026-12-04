import time

import pyotp

from cybersentinel import security


def test_password_policy():
    assert security.password_problems("short", "x")
    assert security.password_problems("alllowercaseletters", "x")
    assert security.password_problems("Jdoe-Password-123", "jdoe")
    assert not security.password_problems("Correct-Horse-9-Battery", "jdoe")
    for _ in range(20):
        assert not security.password_problems(security.generate_temporary_password(), "")


def test_argon2id_hash_and_verify():
    h = security.hash_password("Correct-Horse-9-Battery")
    assert h.startswith("$argon2id$")
    assert security.verify_password(h, "Correct-Horse-9-Battery")
    assert not security.verify_password(h, "wrong")
    assert not security.verify_password(None, "anything")


def test_totp_window_and_replay():
    secret = pyotp.random_base32()
    now = time.time()
    code = pyotp.TOTP(secret).at(now)
    step = security.verify_totp(secret, code, None, now=now)
    assert step == int(now // 30)
    assert security.verify_totp(secret, code, step, now=now) is None
    old = pyotp.TOTP(secret).at(now - 120)
    assert security.verify_totp(secret, old, None, now=now) is None
    assert security.verify_totp(secret, "abcdef", None, now=now) is None


def test_totp_secret_encrypted_and_bound_to_user():
    blob = security.encrypt_totp_secret("JBSWY3DPEHPK3PXP", "user-a")
    assert b"JBSWY3DPEHPK3PXP" not in blob
    assert security.decrypt_totp_secret(blob, "user-a") == "JBSWY3DPEHPK3PXP"
    try:
        security.decrypt_totp_secret(blob, "user-b")
        raise AssertionError("decrypt with another user id must fail")
    except Exception as exc:  # noqa: BLE001
        assert type(exc).__name__ == "InvalidTag"
