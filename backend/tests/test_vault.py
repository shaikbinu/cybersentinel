# ruff: noqa: S603, S607  (the test runs openssl to make a throwaway certificate)
"""Exercises the real OpenBao HTTP client against a local HTTPS server that speaks the AppRole and KV v2 API."""
import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from cybersentinel import vault
from cybersentinel.config import get_settings


@pytest.fixture
def fake_bao(tmp_path, monkeypatch):
    # Same shape as the phase 1 internal CA (deploy/steps/15-secrets-certs.sh before 4 Dec 2026): a CA certificate
    # without a keyUsage extension, and a server certificate issued by it.
    ca_key, ca, key, csr, crt = (tmp_path / n for n in ("ca.key", "ca.crt", "k.pem", "s.csr", "c.pem"))
    run = lambda *a: subprocess.run(list(a), check=True, capture_output=True)  # noqa: E731
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca),
        "-days", "1", "-subj", "/CN=Test Internal CA", "-addext", "basicConstraints=critical,CA:TRUE")
    assert b"Key Usage" not in subprocess.run(["openssl", "x509", "-in", str(ca), "-noout", "-text"],
                                               check=True, capture_output=True).stdout
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr),
        "-subj", "/CN=openbao")
    ext = tmp_path / "ext"
    ext.write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n")
    run("openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key), "-CAcreateserial",
        "-days", "1", "-sha256", "-extfile", str(ext), "-out", str(crt))
    state = {"sealed": False, "calls": [], "revoked": []}

    class H(BaseHTTPRequestHandler):
        def _send(self, code, body):
            out = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def _route(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            state["calls"].append((self.command, self.path, self.headers.get("X-Vault-Token")))
            if state["sealed"]:
                return self._send(503, {"errors": ["Vault is sealed"]})
            if self.path == "/v1/auth/approle/login":
                ok = body == {"role_id": "rid", "secret_id": "sid"}
                return self._send(200, {"auth": {"client_token": "tok"}}) if ok else self._send(400, {})
            if self.path == "/v1/kv/data/connectors/wazuh" and self.headers.get("X-Vault-Token") == "tok":
                return self._send(200, {"data": {"data": {"indexer_user": "u"}}})
            if self.path == "/v1/auth/token/revoke-self":
                state["revoked"].append(self.headers.get("X-Vault-Token"))
                return self._send(204, {})
            return self._send(403, {"errors": ["permission denied"]})

        do_GET = do_POST = _route

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    (tmp_path / "rid").write_text("rid\n")
    (tmp_path / "sid").write_text("sid\n")
    s = get_settings()
    monkeypatch.setattr(s, "bao_addr", f"https://127.0.0.1:{srv.server_address[1]}")
    monkeypatch.setattr(s, "bao_cacert", str(ca))
    monkeypatch.setattr(s, "bao_role_id_file", str(tmp_path / "rid"))
    monkeypatch.setattr(s, "bao_secret_id_file", str(tmp_path / "sid"))
    yield state
    srv.shutdown()


def test_read_kv_logs_in_reads_and_revokes(fake_bao):
    assert vault.read_kv("connectors/wazuh") == {"indexer_user": "u"}
    paths = [c[1] for c in fake_bao["calls"]]
    assert paths == ["/v1/auth/approle/login", "/v1/kv/data/connectors/wazuh", "/v1/auth/token/revoke-self"]
    assert fake_bao["revoked"] == ["tok"]


def test_server_not_signed_by_the_internal_ca_is_refused(fake_bao, tmp_path, monkeypatch):
    other = tmp_path / "other.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp_path / "o.key"),
                    "-out", str(other), "-days", "1", "-subj", "/CN=other"], check=True, capture_output=True)
    monkeypatch.setattr(get_settings(), "bao_cacert", str(other))
    with pytest.raises(vault.VaultError, match="CERTIFICATE_VERIFY_FAILED"):
        vault.read_kv("connectors/wazuh")


def test_read_kv_other_secret_is_refused(fake_bao):
    with pytest.raises(vault.VaultError, match="403"):
        vault.read_kv("platform/postgres_admin")
    assert fake_bao["revoked"] == ["tok"]


def test_sealed_vault_is_reported(fake_bao):
    fake_bao["sealed"] = True
    with pytest.raises(vault.VaultSealed):
        vault.read_kv("connectors/wazuh")


def test_missing_approle_files(fake_bao, monkeypatch):
    monkeypatch.setattr(get_settings(), "bao_role_id_file", "/nonexistent/rid")
    with pytest.raises(vault.VaultError, match="AppRole credentials missing"):
        vault.read_kv("connectors/wazuh")


def test_plain_http_refused(monkeypatch):
    monkeypatch.setattr(get_settings(), "bao_addr", "http://openbao:8200")
    with pytest.raises(vault.VaultError, match="https"):
        vault._call("GET", "sys/health")
