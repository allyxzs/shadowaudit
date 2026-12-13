from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .analyzer import POLICY_HASH, POLICY_VERSION, analyze
from . import store


ROOT = Path(__file__).resolve().parent
PUBLIC = ROOT / "public"
API_KEY = os.getenv("SHADOWAUDIT_API_KEY", "")
SIGNING_KEY = os.getenv("SHADOWAUDIT_SIGNING_KEY", "").encode() or secrets.token_bytes(32)
ALLOWED_ORIGINS = [x.strip() for x in os.getenv("SHADOWAUDIT_CORS_ORIGINS", "").split(",") if x.strip()]


class AuditInput(BaseModel):
    command: str = Field(min_length=1, max_length=600)
    workspace: str | None = Field(default=None, max_length=240)


class ReleaseInput(BaseModel):
    reviewer: str = Field(min_length=2, max_length=80)
    confirmation: str = Field(min_length=1, max_length=80)
    evidence_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")


class VerifyInput(BaseModel):
    token: str = Field(min_length=20, max_length=2048)
    command: str = Field(min_length=1, max_length=600)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def unb64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def signed(value: bytes) -> str:
    return b64url(hmac.new(SIGNING_KEY, value, hashlib.sha256).digest())


def require_api_key(authorization: Annotated[str | None, Header()] = None) -> None:
    if API_KEY and not hmac.compare_digest(authorization or "", f"Bearer {API_KEY}"):
        raise HTTPException(status_code=401, detail="A ShadowAudit API key is required.")


WriteAccess = Annotated[None, Depends(require_api_key)]


app = FastAPI(
    title="ShadowAudit",
    summary="A deterministic gate for agent-proposed commands.",
    description=(
        "ShadowAudit inspects command strings without starting a shell. It returns a policy verdict, "
        "findings and a hash-attested analysis record. Release permits are short-lived, human-approved "
        "and one-use; ShadowAudit itself never executes the command."
    ),
    version=__version__,
    docs_url="/docs",
    redoc_url=None,
)
app.mount("/static", StaticFiles(directory=PUBLIC), name="static")


@app.on_event("startup")
def start() -> None:
    store.initialize()


@app.exception_handler(HTTPException)
async def http_error(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": {"message": str(exc.detail), "status": exc.status_code}})


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError):
    errors = [{"field": ".".join(str(x) for x in e["loc"] if x != "body"), "message": e["msg"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"error": {"message": "Request validation failed.", "fields": errors}})


@app.middleware("http")
async def cors_middleware(request: Request, call_next):
    origin = request.headers.get("origin")
    allow = "*" if "*" in ALLOWED_ORIGINS else origin if origin in ALLOWED_ORIGINS else None
    if request.method == "OPTIONS":
        if not allow:
            return JSONResponse(status_code=403, content={"error": {"message": "Origin not allowed."}})
        return JSONResponse(status_code=204, content=None, headers={
            "Access-Control-Allow-Origin": allow,
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Authorization, Content-Type",
            "Vary": "Origin",
        })
    response = await call_next(request)
    if allow:
        response.headers["Access-Control-Allow-Origin"] = allow
        response.headers["Vary"] = "Origin"
    return response


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(PUBLIC / "index.html")


@app.get("/api/v1/config", tags=["System"])
def config():
    return {"service": "ShadowAudit", "version": __version__, "api_key_required": bool(API_KEY), "policy_version": POLICY_VERSION}


@app.get("/api/v1/health", tags=["System"])
def health():
    return {"status": "ok", "service": "ShadowAudit", "version": __version__, "policy_hash": POLICY_HASH}


@app.get("/api/v1/audits", tags=["Audits"], dependencies=[Depends(require_api_key)])
def audits(limit: int = 30):
    if not 1 <= limit <= 100:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 100")
    return {"data": store.list_audits(limit)}


@app.post("/api/v1/audits", status_code=201, tags=["Audits"], dependencies=[Depends(require_api_key)])
def create_audit(body: AuditInput):
    audit_id = uuid4().hex[:16]
    created_at = iso(utc_now())
    report = analyze(body.command, body.workspace)
    report["id"] = audit_id
    report["created_at"] = created_at
    report["proof"]["attestation"] = signed(canonical(report["proof"]))
    store.save_audit(audit_id, created_at, body.command.strip(), report)
    return report


@app.get("/api/v1/audits/{audit_id}", tags=["Audits"], dependencies=[Depends(require_api_key)])
def get_audit(audit_id: str):
    audit = store.get_audit(audit_id)
    if audit is None:
        raise HTTPException(status_code=404, detail="Audit record not found.")
    return audit


@app.post("/api/v1/audits/{audit_id}/release", tags=["Release"], dependencies=[Depends(require_api_key)])
def release(audit_id: str, body: ReleaseInput):
    audit = store.get_audit(audit_id)
    if audit is None:
        raise HTTPException(status_code=404, detail="Audit record not found.")
    if audit["verdict"] == "block":
        raise HTTPException(status_code=409, detail="Blocked commands cannot receive a release permit.")
    expected = f"RELEASE {audit_id[:8].upper()}"
    if body.confirmation.strip() != expected:
        raise HTTPException(status_code=422, detail=f'Type exactly "{expected}" to confirm review.')
    evidence = body.evidence_sha256.lower() if body.evidence_sha256 else None
    if audit["verdict"] == "review" and not evidence:
        raise HTTPException(status_code=422, detail="A SHA-256 digest of the reviewed dry-run or change plan is required.")
    reviewer = body.reviewer.strip()
    if len(reviewer) < 2:
        raise HTTPException(status_code=422, detail="Reviewer name must contain at least two characters.")
    issued = utc_now()
    expires = issued + timedelta(seconds=90)
    nonce = secrets.token_urlsafe(18)
    claims = {"v": 1, "audit_id": audit_id, "command_sha256": audit["command_sha256"], "nonce": nonce, "exp": int(expires.timestamp())}
    payload = b64url(canonical(claims))
    token = f"{payload}.{signed(payload.encode())}"
    store.save_permit(nonce, audit_id, reviewer, evidence, iso(issued), iso(expires))
    return {
        "permit": token,
        "permit_type": "single-use / 90 seconds",
        "audit_id": audit_id,
        "command_sha256": audit["command_sha256"],
        "reviewer": reviewer,
        "evidence_sha256": evidence,
        "expires_at": iso(expires),
        "execution_note": "Permit only. ShadowAudit does not execute the command.",
    }


@app.post("/api/v1/permits/verify", tags=["Release"], dependencies=[Depends(require_api_key)])
def verify_permit(body: VerifyInput):
    try:
        payload, signature = body.token.split(".", 1)
        expected = signed(payload.encode())
        if not hmac.compare_digest(signature, expected):
            raise ValueError("signature")
        claims = json.loads(unb64url(payload))
    except Exception:
        raise HTTPException(status_code=401, detail="Permit is invalid.")
    command_hash = hashlib.sha256(body.command.strip().encode()).hexdigest()
    if claims.get("exp", 0) < int(utc_now().timestamp()):
        raise HTTPException(status_code=401, detail="Permit has expired.")
    if not hmac.compare_digest(str(claims.get("command_sha256", "")), command_hash):
        raise HTTPException(status_code=409, detail="Command does not match the approved audit record.")
    permit = store.consume_permit(claims.get("nonce", ""), claims.get("audit_id", ""), command_hash, utc_now())
    if permit is None:
        raise HTTPException(status_code=409, detail="Permit was already used, expired or revoked.")
    return {"valid": True, "audit_id": permit["audit_id"], "reviewer": permit["reviewer"], "evidence_sha256": permit["evidence_sha256"], "one_use_consumed": True, "not_executed_by_shadowaudit": True}

