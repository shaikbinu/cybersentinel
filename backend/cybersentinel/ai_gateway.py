"""AI Gateway (module 5): the only component that talks to a model.

Runs as its own container (cs-ai-gateway, 172.31.40.10 on the cs_ai network, the only address UFW lets reach the
production Ollama on 172.31.40.1:11434). The API calls it over the internal cs_app network with a shared token;
nothing else holds that token. The gateway:

- serves the local models, and one external provider for one purpose: the Claude review of an incident
  (review.py), switched on per client on the Integrations page,
- allows only the models listed in CS_AI_MODELS (empty = whatever is installed); the first is the default,
- caps prompt size and answer length, and enforces a timeout,
- keeps no state: the API records every request and answer in its audit trail (core.ai_requests).

Claude (/v1/claude): the request leaves through the egress proxy only (CS_EGRESS_PROXY; without one the gateway
refuses, it never connects directly), to api.anthropic.com only once an administrator approved that host. The API
key is not kept here: the caller reads it from OpenBao and sends it with each request over the internal network.
The model is fixed by CS_CLAUDE_MODEL. What is sent is decided by the caller, which masks user names and internal
addresses first when the client's setting says so.

Run: uvicorn cybersentinel.ai_gateway:app --host 0.0.0.0 --port 8100
"""

import hmac
import json
import re
import time
import urllib.error
import urllib.request
from typing import Literal

import anthropic
from anthropic import Anthropic, DefaultHttpxClient
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .config import _read_secret, get_settings

MAX_PROMPT = 60_000
_THINK = re.compile(r"<think>.*?</think>", re.S)


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["system", "user"]
    content: str = Field(max_length=MAX_PROMPT)


class GenerateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: str = Field(max_length=64)
    model: str | None = Field(default=None, max_length=128)
    messages: list[Message] = Field(min_length=1, max_length=8)
    max_tokens: int = Field(default=800, ge=16, le=4000)
    # Optional JSON schema: Ollama then constrains the answer to it (structured output), which also keeps the
    # model's reasoning out of the answer.
    format: dict | None = None


def _ollama(method: str, path: str, body: dict | None = None, timeout: float = 10) -> dict:
    s = get_settings()
    req = urllib.request.Request(s.ollama_url.rstrip("/") + path, method=method,  # noqa: S310 (internal URL)
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy
    with opener.open(req, timeout=timeout) as r:  # noqa: S310
        return json.loads(r.read() or b"{}")


def installed_models() -> list[str]:
    return sorted(m.get("name", "") for m in _ollama("GET", "/api/tags").get("models", []) if m.get("name"))


def allowed_models() -> list[str]:
    s = get_settings()
    listed = [m.strip() for m in s.ai_models.split(",") if m.strip()]
    have = installed_models()
    return [m for m in listed if m in have] if listed else have  # listed order: the first is the default


def embed_model() -> str | None:
    """The approved embedding model if it is installed (module 6, knowledge search)."""
    name = get_settings().ai_embed_model.strip()
    if not name:
        return None
    have = installed_models()
    return name if name in have or f"{name}:latest" in have else None


class EmbedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    texts: list[str] = Field(min_length=1, max_length=64)


def _check_token(token: str | None) -> None:
    expected = _read_secret(get_settings().ai_gateway_token_file) or ""
    if not expected or not token or not hmac.compare_digest(token, expected):
        raise HTTPException(401, "invalid gateway token")


app = FastAPI(title="Cyber Sentinel AI Gateway", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
def health():
    try:
        return {"status": "ok", "ollama": True, "models": allowed_models()}
    except (OSError, ValueError):
        return {"status": "ok", "ollama": False, "models": []}


@app.get("/v1/models")
def models(x_gateway_token: str | None = Header(default=None)):
    _check_token(x_gateway_token)
    try:
        return {"models": [m for m in allowed_models() if m != get_settings().ai_embed_model],
                "embed_model": embed_model()}
    except (OSError, ValueError) as e:
        raise HTTPException(503, f"local model server not reachable: {type(e).__name__}") from None


@app.post("/v1/generate")
def generate(body: GenerateIn, x_gateway_token: str | None = Header(default=None)):
    _check_token(x_gateway_token)
    if sum(len(m.content) for m in body.messages) > MAX_PROMPT:
        raise HTTPException(413, "prompt too large")
    try:
        allowed = allowed_models()
    except (OSError, ValueError) as e:
        raise HTTPException(503, f"local model server not reachable: {type(e).__name__}") from None
    model = body.model or (allowed[0] if allowed else None)
    if not model or model not in allowed:
        raise HTTPException(409, "no approved local model installed" if not allowed else "model not allowed")
    started = time.monotonic()
    req = {"model": model, "stream": False, "think": False,  # analysts need the answer, not the reasoning
           "messages": [m.model_dump() for m in body.messages],
           "options": {"temperature": 0.2, "num_predict": body.max_tokens}}
    if body.format is not None:
        req["format"] = body.format
    timeout = get_settings().ai_timeout_seconds
    try:
        try:
            r = _ollama("POST", "/api/chat", req, timeout=timeout)
        except urllib.error.HTTPError as e:
            if e.code != 400:
                raise
            req.pop("think")  # models without a thinking mode may refuse the option
            r = _ollama("POST", "/api/chat", req, timeout=timeout)
    except urllib.error.HTTPError as e:
        raise HTTPException(502, f"model server answered {e.code}") from None
    except (OSError, ValueError) as e:
        raise HTTPException(504, f"model call failed: {type(e).__name__}") from None
    content = _THINK.sub("", str((r.get("message") or {}).get("content", "")))
    if "</think>" in content:  # reasoning without an opening tag (some chat templates add it themselves)
        content = content.rsplit("</think>", 1)[1]
    content = content.strip()
    return {
        "model": model,
        "content": content[:20_000],
        "prompt_tokens": r.get("prompt_eval_count"),
        "completion_tokens": r.get("eval_count"),
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


@app.post("/v1/embed")
def embed(body: EmbedIn, x_gateway_token: str | None = Header(default=None)):
    _check_token(x_gateway_token)
    if any(len(t) > 8000 for t in body.texts):
        raise HTTPException(413, "text too long")
    try:
        model = embed_model()
    except (OSError, ValueError) as e:
        raise HTTPException(503, f"local model server not reachable: {type(e).__name__}") from None
    if not model:
        raise HTTPException(409, "no approved embedding model installed")
    try:
        r = _ollama("POST", "/api/embed", {"model": model, "input": body.texts},
                    timeout=get_settings().ai_timeout_seconds)
    except urllib.error.HTTPError as e:
        raise HTTPException(502, f"model server answered {e.code}") from None
    except (OSError, ValueError) as e:
        raise HTTPException(504, f"model call failed: {type(e).__name__}") from None
    vectors = r.get("embeddings") or []
    if len(vectors) != len(body.texts):
        raise HTTPException(502, "model server returned the wrong number of embeddings")
    return {"model": model, "embeddings": vectors}


# --- Claude (external provider, review of incidents only) ---------------------------------------------------------

# A request a safety classifier declines is tried once more, inside the same call, on the model Anthropic
# recommends for that kind of refusal; the answer names the model that wrote it.
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class ClaudeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: str = Field(max_length=64)
    system: str = Field(min_length=1, max_length=8000)
    prompt: str = Field(min_length=1, max_length=MAX_PROMPT)
    max_tokens: int = Field(default=4000, ge=256, le=16000)
    effort: Literal["low", "medium", "high"] = "medium"
    format: dict | None = None      # JSON schema of the answer (structured output)


def _claude_client(key: str) -> Anthropic:
    s = get_settings()
    if not s.egress_proxy:
        raise HTTPException(503, "no outbound proxy is set for the AI Gateway (CS_EGRESS_PROXY): nothing was sent")
    return Anthropic(api_key=key, timeout=float(s.ai_timeout_seconds), max_retries=1,
                     http_client=DefaultHttpxClient(proxy=s.egress_proxy))


@app.post("/v1/claude")
def claude(body: ClaudeIn, x_gateway_token: str | None = Header(default=None),
           x_provider_key: str | None = Header(default=None)):
    _check_token(x_gateway_token)
    if not x_provider_key:
        raise HTTPException(400, "no Claude API key was sent with the request")
    model = get_settings().claude_model
    config: dict = {"effort": body.effort}
    if body.format is not None:
        config["format"] = {"type": "json_schema", "schema": body.format}
    started = time.monotonic()
    client = _claude_client(x_provider_key)
    try:
        # Thinking is always on with this model and is not configured here; effort sets its depth.
        r = client.beta.messages.create(
            model=model, max_tokens=body.max_tokens, system=body.system,
            messages=[{"role": "user", "content": body.prompt}], output_config=config,
            betas=[FALLBACK_BETA], fallbacks="default")
    except anthropic.AuthenticationError:
        raise HTTPException(502, "Claude refused the API key") from None
    except anthropic.PermissionDeniedError:
        raise HTTPException(502, f"the API key may not use {model}") from None
    except anthropic.NotFoundError:
        raise HTTPException(502, f"Claude does not know the model {model}") from None
    except anthropic.BadRequestError as e:
        raise HTTPException(502, f"Claude did not accept the request: {str(e.message)[:200]}") from None
    except anthropic.RateLimitError:
        raise HTTPException(429, "the Claude rate limit was reached; try again later") from None
    except anthropic.APIStatusError as e:
        raise HTTPException(502, f"Claude answered {e.status_code}") from None
    except anthropic.APIConnectionError as e:
        raise HTTPException(504, f"Claude is not reachable through the proxy ({type(e).__name__})") from None
    finally:
        client.close()
    if r.stop_reason == "refusal":
        category = getattr(r.stop_details, "category", None) or "no category given"
        raise HTTPException(422, f"Claude declined the request ({category})")
    if r.stop_reason != "end_turn":             # max_tokens, schema_enforcement_failed: nothing usable
        raise HTTPException(502, f"Claude gave no usable answer ({r.stop_reason})")
    content = next((b.text for b in reversed(r.content) if b.type == "text"), "").strip()
    steps = getattr(r.usage, "iterations", None) or []
    return {
        "model": r.model,
        "asked_model": model,
        "fallback": any(getattr(i, "type", None) == "fallback_message" for i in steps),
        "content": content[:40_000],
        "prompt_tokens": r.usage.input_tokens,
        "completion_tokens": r.usage.output_tokens,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "request_id": getattr(r, "_request_id", None),
    }
