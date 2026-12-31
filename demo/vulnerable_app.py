"""A tiny, intentionally vulnerable web app — a local target for demos and tests.

It is NOT part of Hydra; it is something to point Hydra at. Every endpoint below
has a deliberate flaw matching one attack head, so the verifier's proofs
genuinely reproduce against it. Never expose this app.

Run it locally:

    uvicorn demo.vulnerable_app:app --port 3000
"""

from __future__ import annotations

from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse, PlainTextResponse

app = FastAPI()
# Deliberately no hardening headers (CSP, HSTS, X-Frame-Options, etc.) are
# set anywhere in this app — matches the "security_headers" head.

# Pretend user records. A real app would require auth and an ownership check.
_USERS = {1: "user1@demo", 2: "user2@demo", 3: "user3@demo"}


@app.get("/")
def root() -> dict[str, bool]:
    """A trivial root so recon sees the target as reachable."""

    return {"ok": True}


@app.get("/api/users/{user_id}")
def get_user(user_id: int) -> dict[str, object]:
    """Broken access control: returns any user's record with no auth check."""

    return {"id": user_id, "email": _USERS.get(user_id, f"user{user_id}@demo")}


@app.get("/api/search")
def search(q: str = "") -> PlainTextResponse:
    """Injection: a quote in the query leaks a raw SQL error."""

    if "'" in q:
        return PlainTextResponse('You have an error in your SQL syntax near "\'"')
    return PlainTextResponse("no results")


@app.get("/config.json")
def config() -> JSONResponse:
    """Data exposure: a secrets-bearing config file served to anyone."""

    return JSONResponse({"SECRET_KEY": "demo-not-a-real-secret", "DEBUG": True})


@app.get("/static/app.js")
def app_js() -> Response:
    """Secrets: a live-looking API key hardcoded into client JavaScript."""

    body = 'const apiKey = "sk_live_FAKEdemokey123";\n'
    return Response(content=body, media_type="text/javascript")


@app.post("/api/transfer")
def transfer(amount: float = 0.0) -> dict[str, object]:
    """Business logic: accepts any amount, including negatives."""

    return {"status": "accepted", "amount": amount}


@app.post("/api/account/email")
def change_email(email: str = "attacker@evil.example") -> dict[str, object]:
    """CSRF: changes the account email with no anti-CSRF token required."""

    return {"status": "email updated", "email": email}
