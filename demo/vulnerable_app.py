"""A tiny, intentionally vulnerable web app — a local target for demos and tests.

It is NOT part of Hydra; it is something to point Hydra at. It has a real
broken-access-control flaw: any user's record can be read without
authentication, so the verifier's proof genuinely reproduces against it.

Run it locally (never expose it):

    uvicorn demo.vulnerable_app:app --port 3000
"""

from __future__ import annotations

from fastapi import FastAPI

app = FastAPI()

# Pretend user records. In a real app these would require authentication and an
# ownership check; here, on purpose, they do not.
_USERS = {1: "user1@demo", 2: "user2@demo", 3: "user3@demo"}


@app.get("/")
def root() -> dict[str, bool]:
    """A trivial root so recon sees the target as reachable."""

    return {"ok": True}


@app.get("/api/users/{user_id}")
def get_user(user_id: int) -> dict[str, object]:
    """Return any user's record with no auth check — the planted vulnerability."""

    return {"id": user_id, "email": _USERS.get(user_id, f"user{user_id}@demo")}
