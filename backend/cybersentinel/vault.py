"""Minimal OpenBao client for workers: AppRole login and KV v2 reads.

The role id and secret id are files written by a deploy step (root-only directory on the host, mounted
read-only). OpenBao may be sealed after a reboot until the custodians unseal it; callers retry.
"""

import json
import ssl
import urllib.error
import urllib.request

from .config import _read_secret, get_settings


class VaultError(RuntimeError):
    pass


class VaultSealed(VaultError):
    pass


def _call(method: str, path: str, token: str | None = None, body: dict | None = None) -> dict:
    s = get_settings()
    if not s.bao_addr.startswith("https://"):
        raise VaultError("CS_BAO_ADDR must be an https:// URL")
    ctx = ssl.create_default_context(cafile=s.bao_cacert)
    # Python 3.13 turns on strict X.509 checks, which reject the phase 1 internal CA (created without a keyUsage
    # extension). Chain, expiry and hostname are still verified against that CA.
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{s.bao_addr}/v1/{path}", method=method, data=data)  # noqa: S310 (https only)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Vault-Token", token)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as r:  # noqa: S310
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        if e.code == 503:
            raise VaultSealed("OpenBao is sealed: the custodians must unseal it") from None
        raise VaultError(f"OpenBao answered {e.code} for {path}") from None
    except urllib.error.URLError as e:
        raise VaultError(f"OpenBao not reachable: {e.reason}") from None


def _login() -> str:
    s = get_settings()
    try:
        role_id = _read_secret(s.bao_role_id_file)
        secret_id = _read_secret(s.bao_secret_id_file)
    except OSError:
        role_id = secret_id = None
    if not role_id or not secret_id:
        raise VaultError("AppRole credentials missing: run the connector's credential step first")
    login = _call("POST", "auth/approle/login", body={"role_id": role_id, "secret_id": secret_id})
    return login["auth"]["client_token"]


def _revoke(token: str) -> None:
    try:
        _call("POST", "auth/token/revoke-self", token=token)
    except VaultError:
        pass


def read_kv(path: str) -> dict:
    """Log in with the worker's AppRole and read one KV v2 secret (path below the kv/ mount)."""
    token = _login()
    try:
        return _call("GET", f"kv/data/{path}", token=token)["data"]["data"]
    finally:
        _revoke(token)


def write_kv(path: str, values: dict, merge: bool = True) -> list[str]:
    """Write a KV v2 secret, keeping fields not given (merge). Returns the field names now stored, never values."""
    token = _login()
    try:
        current: dict = {}
        if merge:
            try:
                current = _call("GET", f"kv/data/{path}", token=token)["data"]["data"] or {}
            except VaultError as e:
                if "404" not in str(e):
                    raise
        current.update({k: v for k, v in values.items() if v not in (None, "")})
        _call("POST", f"kv/data/{path}", token=token, body={"data": current})
        return sorted(current)
    finally:
        _revoke(token)


def delete_kv(path: str) -> None:
    """Remove a KV v2 secret with all its versions (an integration removed on the Integrations page)."""
    token = _login()
    try:
        try:
            _call("DELETE", f"kv/metadata/{path}", token=token)
        except VaultError as e:
            if "404" not in str(e):
                raise
    finally:
        _revoke(token)
