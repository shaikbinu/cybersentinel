"""Veeam Backup & Replication connector (container cs-veeam). Read-only.

It signs in to the Veeam REST API (default port 9419) with an account that has the Veeam role Veeam Backup Viewer,
and then only reads (GET):

- /api/v1/backupInfrastructure/repositories           each repository and its settings (immutability)
- /api/v1/backupInfrastructure/repositories/states    capacity, free space, online
- /api/v1/backupInfrastructure/scaleOutRepositories   which repositories are extents of a scale-out repository
- /api/v1/serverInfo                                  server name and build (Veeam answers this to administrators
                                                      only: with a Viewer account it is skipped)

The only requests that are not GET are the sign-in (POST /api/oauth2/token) and the sign-out
(POST /api/oauth2/logout). Nothing in Veeam is created, changed, started or deleted, and the Viewer role could not
do so anyway. Job results and tampering are not read here: they come from the event log through Wazuh (backup.py).

Every five minutes the result is stored as the connector's status detail; the Backup Security page and the BK-07 and
BK-08 findings read it from there.

Run:  python -m cybersentinel.connectors.veeam            (loop)
      python -m cybersentinel.connectors.veeam --health   (exit 0 if the loop is alive)
"""

import http.client
import json
import logging
import re
import sys
import time
import urllib.parse
from typing import Any

from sqlalchemy.orm import Session

from ..feeds import clean
from . import lan
from .wazuh import MAX_BODY, NotJson, PinError, PinnedClient, fingerprint

log = logging.getLogger("cybersentinel.connectors.veeam")
NAME = "veeam"
POLL_SECONDS = 300
PAGE = 200
MAX_PAGES = 5
# x-api-version, newest first: 12.3.1 and later, 12.3.0, 12.2, 12.1, 12.0
API_VERSIONS = ("1.2-rev1", "1.2-rev0", "1.1-rev2", "1.1-rev1", "1.1-rev0")
REPOSITORIES = "/api/v1/backupInfrastructure/repositories"
STATES = "/api/v1/backupInfrastructure/repositories/states"
SCALE_OUT = "/api/v1/backupInfrastructure/scaleOutRepositories"
SERVER_INFO = "/api/v1/serverInfo"

TYPES = {
    "WinLocal": "Windows", "LinuxLocal": "Linux", "LinuxHardened": "Hardened Linux", "Smb": "SMB share",
    "Nfs": "NFS share", "AmazonS3": "Amazon S3", "AmazonS3Glacier": "Amazon S3 Glacier",
    "AmazonSnowballEdge": "AWS Snowball Edge", "S3Compatible": "S3 compatible", "AzureBlob": "Azure Blob",
    "AzureArchive": "Azure Archive", "AzureDataBox": "Azure Data Box", "GoogleCloud": "Google Cloud",
    "IBMCloud": "IBM Cloud", "WasabiCloud": "Wasabi", "DDBoost": "Dell Data Domain", "ExaGrid": "ExaGrid",
    "HPStoreOnceIntegration": "HPE StoreOnce", "Quantum": "Quantum DXi", "Infinidat": "Infinidat",
    "Fujitsu": "Fujitsu", "ExtendableRepository": "Scale-out",
}
# Plain disk and share repositories: Veeam offers no immutability for them
NEVER_IMMUTABLE = {"WinLocal", "LinuxLocal", "Smb", "Nfs"}

_token: dict[str, Any] = {}     # the session of the running loop: key, access token, API version, expiry


class SessionEnded(PermissionError):
    """Veeam no longer accepts the access token: sign in again."""


class VeeamClient(PinnedClient):
    """PinnedClient that can also send the form-encoded sign-in. Nothing (and so no password) is sent until the
    certificate matches the trusted fingerprint."""

    def form(self, path: str, headers: dict[str, str], fields: dict[str, str]) -> tuple[int, Any]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
        try:
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True) if conn.sock else None
            if not der or fingerprint(der) != self.pin:
                raise PinError(f"certificate of {self.host}:{self.port} does not match the pinned fingerprint")
            hdrs = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded", **headers}
            conn.request("POST", path, body=urllib.parse.urlencode(fields).encode(), headers=hdrs)
            r = conn.getresponse()
            raw = r.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise ValueError("response too large")
            try:
                return r.status, json.loads(raw) if raw.strip() else None
            except ValueError:
                return r.status, {"message": raw[:300].decode("utf-8", "replace")}
        finally:
            conn.close()


def client(ip: str, port: int, creds: dict, timeout: float = 30) -> VeeamClient:
    pin = (creds.get(lan.pin_key(ip, port)) or "").replace(":", "").lower()
    if not pin:
        raise PinError(f"the certificate of {ip}:{port} is not trusted yet: run a connection test and trust it")
    return VeeamClient(f"https://{ip}:{port}", pin, timeout=timeout)


def _message(body: Any) -> str:
    if isinstance(body, dict):
        return clean(body.get("message") or body.get("error_description") or body.get("error") or "", 200)
    return ""


def sign_in(c, user: str, password: str) -> dict:
    """{"access": token, "version": x-api-version, "expires": monotonic time}. Tries the newest API version first and
    an older one only when the server says it does not know the version."""
    last = ""
    for version in API_VERSIONS:
        status, body = c.form("/api/oauth2/token", {"x-api-version": version},
                              {"grant_type": "password", "username": user, "password": password})
        if status == 200 and isinstance(body, dict) and body.get("access_token"):
            try:
                life = max(60, int(body.get("expires_in") or 900))
            except (TypeError, ValueError):
                life = 900
            return {"access": str(body["access_token"]), "version": version, "expires": time.monotonic() + life - 60}
        last = _message(body)
        if "version" in last.lower() and status in (400, 404, 406, 415):
            continue
        if status in (400, 401, 403):
            raise PermissionError("Veeam refused the user name or password" + (f": {last}" if last else "")
                                  + ". If MFA is on in Veeam, mark the account as a service account")
        raise RuntimeError(f"Veeam answered {status} to the sign-in" + (f": {last}" if last else "")
                           + ": check the address and that the port is the Veeam REST API (9419)")
    raise RuntimeError("this Veeam server offers none of the REST API versions of Veeam 12"
                       + (f": {last}" if last else ""))


def sign_out(c, session: dict) -> None:
    try:
        c.form("/api/oauth2/logout", _headers(session), {})
    except (OSError, PinError, ValueError) as e:
        log.info("veeam: sign-out failed: %s", e)


def _headers(session: dict) -> dict[str, str]:
    return {"x-api-version": session["version"], "Authorization": f"Bearer {session['access']}"}


def get(c, session: dict, path: str) -> Any:
    """One read. Only GET is ever sent with the session."""
    try:
        status, body = c.request("GET", path, _headers(session))
    except NotJson as e:
        raise RuntimeError(f"Veeam answered {e.status} with something that is not JSON: check the address and "
                           "port point at the Veeam REST API") from None
    if status == 401:
        raise SessionEnded("Veeam no longer accepts the session")
    if status == 403:
        raise PermissionError(f"the Veeam account's role may not read {path}")
    if status != 200:
        raise RuntimeError(f"Veeam answered {status} for {path}" + (f": {_message(body)}" if _message(body) else ""))
    return body


def get_all(c, session: dict, path: str) -> list[dict]:
    out: list[dict] = []
    for page in range(MAX_PAGES):
        body = get(c, session, f"{path}?skip={page * PAGE}&limit={PAGE}")
        rows = (body or {}).get("data") if isinstance(body, dict) else None
        rows = [r for r in rows or [] if isinstance(r, dict)]
        out += rows
        total = ((body or {}).get("pagination") or {}).get("total") if isinstance(body, dict) else None
        if len(rows) < PAGE or (isinstance(total, int) and len(out) >= total):
            break
    return out


# -- Reading the answers (pure functions) ----------------------------------------------------------------------------

def _num(v: Any) -> float | None:
    try:
        n = float(v)
    except (TypeError, ValueError):
        return None
    return round(n, 1) if n >= 0 else None


def _days(v: Any) -> int | None:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if 0 < n < 100000 else None


def _find_immutability(node: Any, depth: int = 0) -> Any:
    """The first value stored under a key that names immutability, anywhere in a repository's settings."""
    if depth > 6 or not isinstance(node, dict):
        return None
    for k, v in node.items():
        if "immutab" in str(k).lower():
            return {"_key": str(k), "_value": v}
    for v in node.values():
        found = _find_immutability(v, depth + 1)
        if found is not None:
            return found
    return None


def immutability(repo: dict) -> tuple[bool | None, int | None]:
    """(on, days). None = Veeam does not say for this kind of repository. A hardened Linux repository is always
    immutable; object storage says so in its bucket or container settings; plain disks and shares never are."""
    kind = str(repo.get("type") or "")
    found = _find_immutability({k: v for k, v in repo.items() if k not in ("name", "description")})
    if found is not None:
        v = found["_value"]
        if isinstance(v, dict):
            on = v.get("isEnabled", v.get("enabled"))
            days = _days(v.get("daysCount", v.get("days")))
            if on is None:
                on = days is not None
            return bool(on), days if on else None
        if isinstance(v, bool):
            return v, None
        days = _days(v)              # for example makeRecentBackupsImmutableDays
        if days is not None:
            return True, days
        return (True, None) if kind == "LinuxHardened" else (False, None)
    if kind == "LinuxHardened":
        return True, None
    if kind in NEVER_IMMUTABLE:
        return False, None
    return None, None


def type_label(kind: Any) -> str:
    kind = str(kind or "")
    return TYPES.get(kind) or clean(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", kind), 60) or "Unknown"


def build(repos: list[dict], states: list[dict], scale_out: list[dict]) -> list[dict]:
    """One row per repository: settings joined with its state by id, and the scale-out repository it belongs to.
    Names and paths are data from the Veeam server: shown as text."""
    state = {str(s.get("id")): s for s in states}
    member: dict[str, str] = {}
    for s in scale_out:
        name = clean(s.get("name"), 120)
        perf = (s.get("performanceTier") or {}).get("performanceExtents") or []
        cap = (s.get("capacityTier") or {}).get("extents") or []
        arch = (s.get("archiveTier") or {}).get("extentId")
        for e in [*perf, *cap, {"id": arch}]:
            eid = e.get("id") if isinstance(e, dict) else e
            if eid:
                member[str(eid)] = name
    out = []
    for r in repos:
        rid = str(r.get("id"))
        if str(r.get("type")) == "ExtendableRepository":
            continue
        s = state.get(rid) or {}
        cap, free = _num(s.get("capacityGB")), _num(s.get("freeGB"))
        if not cap:                       # object storage reports no size
            cap, free = None, None
        on, days = immutability(r)
        online = s.get("isOnline")
        out.append({"name": clean(r.get("name") or s.get("name"), 120),
                    "type": type_label(r.get("type") or s.get("type")),
                    "host": clean(s.get("hostName"), 120) or None,
                    "path": clean(s.get("path") or (r.get("repository") or {}).get("path"), 200) or None,
                    "capacity_gb": cap, "free_gb": free, "immutable": on, "immutable_days": days,
                    "online": online if isinstance(online, bool) else None, "member_of": member.get(rid)})
    return out[:500]


# -- Polling -----------------------------------------------------------------------------------------------------------

def _session(c, creds: dict, key: str, fresh: bool = False) -> dict:
    if not fresh and _token.get("key") == key and _token.get("expires", 0) > time.monotonic():
        return _token
    if not creds.get("username") or not creds.get("password"):
        raise PermissionError("Veeam account or password missing")
    _token.clear()
    _token.update(sign_in(c, creds["username"], creds["password"]), key=key)
    return _token


def read(c, session: dict) -> dict:
    """Everything the connector reads, with the session given."""
    repos = get_all(c, session, REPOSITORIES)
    states = get_all(c, session, STATES)
    skipped: list[str] = []
    try:
        scale_out = get_all(c, session, SCALE_OUT)
    except (PermissionError, RuntimeError, ValueError) as e:
        log.info("veeam: scale-out repositories skipped: %s", e)
        scale_out, skipped = [], ["scale-out repositories"]
    server = None
    try:
        info = get(c, session, SERVER_INFO)
        if isinstance(info, dict):
            server = {"name": clean(info.get("name"), 120), "version": clean(info.get("buildVersion"), 40)}
    except (PermissionError, RuntimeError, ValueError) as e:
        log.debug("veeam: server info not read (administrators only, expected with a Viewer account): %s", e)
    return {"server": server, "api_version": session["version"], "repositories": build(repos, states, scale_out),
            "skipped": skipped}


def poll(db: Session, creds: dict) -> dict:
    targets = [x for x in lan.wanted(db, NAME) if x in lan.applied(db, NAME)]
    if not targets:
        raise RuntimeError("the firewall does not allow the Veeam address yet")
    ip, port = targets[0]
    c = client(ip, port, creds)
    key = f"{ip}:{port}:{creds.get('username')}"
    try:
        detail = read(c, _session(c, creds, key))
    except SessionEnded:
        detail = read(c, _session(c, creds, key, fresh=True))   # the session ended early: sign in once more
    except PermissionError:
        _token.clear()
        raise
    return {**detail, "address": f"{ip}:{port}"}


def connection_test(db: Session) -> tuple[bool, str, dict]:
    from .. import integrations
    from ..vault import VaultError, read_kv
    try:
        creds = read_kv(integrations.vault_path(db, NAME))
    except VaultError as e:
        creds, vault_err = {}, str(e)
    else:
        vault_err = ""
    ok, msg, extra, targets = lan.precheck(db, NAME, creds)
    if not ok:
        return False, (msg + (f" ({vault_err})" if vault_err and "trust" not in msg else "")), extra
    if not creds.get("username") or not creds.get("password"):
        return False, "Certificate trusted. Now enter the Veeam account and its password and save", extra
    ip, port = targets[0]
    c = client(ip, port, creds, timeout=20)
    try:
        session = sign_in(c, creds["username"], creds["password"])
        try:
            detail = read(c, session)
        finally:
            sign_out(c, session)
    except (OSError, PinError, PermissionError, RuntimeError, ValueError) as e:
        return False, str(e)[:480], extra
    rows = detail["repositories"]
    on = sum(1 for r in rows if r["immutable"])
    off = sum(1 for r in rows if r["immutable"] is False)
    unknown = len(rows) - on - off
    who = f"{detail['server']['name']} (Veeam {detail['server']['version']})" if detail["server"] else f"{ip}:{port}"
    gap = f" Not read: {', '.join(detail['skipped'])}." if detail["skipped"] else ""
    tail = f" {msg}." if msg else ""
    return (True, (f"Connected to {who} read-only, REST API {detail['api_version']}. {len(rows)} repository(ies): "
                   f"immutability on for {on}, off for {off}"
                   + (f", not reported for {unknown}" if unknown else "") + f".{gap}{tail}"),
            {**extra, "server": detail["server"]})


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    lan.loop(NAME, poll, connection_test, poll_seconds=POLL_SECONDS)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
