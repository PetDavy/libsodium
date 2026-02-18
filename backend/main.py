from __future__ import annotations

import os
import base64
from hashlib import sha256
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from nacl import pwhash
from nacl.bindings import crypto_box_seed_keypair
from nacl.public import SealedBox, PublicKey

app = FastAPI(title="LibSodium Demo Backend")

ALLOWED_ORIGINS = os.environ.get(
    "ALLOWED_ORIGINS",
    "http://localhost:5173,http://localhost:3000",
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- In-memory state (single-user demo) ---
# Seed is fixed for the lifetime of this server process.
# The frontend derives a keypair from (password, seed) deterministically.
SEED: bytes = os.urandom(16)
stored_public_key: Optional[bytes] = None

MOCK_RECORDS = [
    {"id": 1, "label": "Secret Note 1",   "value": "The meeting is at noon on Friday"},
    {"id": 2, "label": "Secret Note 2",   "value": "Backup server is in room B-12"},
    {"id": 3, "label": "Secret Note 3",   "value": "The Wi-Fi password is changeme123"},
    {"id": 4, "label": "Secret Note 4",   "value": "Launch date confirmed: March 1st"},
    {"id": 5, "label": "Secret Note 5",   "value": "Contact Alice before the deadline"},
]


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    padding = (4 - len(s) % 4) % 4
    return base64.urlsafe_b64decode(s + "=" * padding)


def deterministic_box_keypair(seed: bytes, password: str):
    """Derive a Curve25519 keypair deterministically from (password, seed) via Argon2id.
    Identical to what the frontend does with sodium.crypto_pwhash + crypto_box_seed_keypair.
    """
    nacl_seed = pwhash.argon2id.kdf(
        size=32,
        password=password.encode(),
        salt=seed,
        opslimit=pwhash.argon2id.OPSLIMIT_MODERATE,
        memlimit=pwhash.argon2id.MEMLIMIT_MODERATE,
    )
    pk, sk = crypto_box_seed_keypair(nacl_seed)
    return pk, sk


def pk_fingerprint(pk: bytes) -> str:
    """First 6 base64url chars of the SHA-256 of the public key — for display."""
    return b64e(sha256(pk).digest())[:6]


class PublicKeyPayload(BaseModel):
    public_key: str  # base64url-encoded 32-byte Curve25519 public key


class KeygenTestPayload(BaseModel):
    password: str
    seed: str  # base64url-encoded 16-byte salt


@app.get("/api/seed")
def get_seed():
    """
    Return the server-generated 16-byte seed (base64url).
    The client uses this as the Argon2id salt when deriving a keypair from their password.
    """
    return {"seed": b64e(SEED)}


@app.post("/api/public-key")
def set_public_key(payload: PublicKeyPayload):
    """Store the client's Curve25519 public key for encrypting data."""
    global stored_public_key
    try:
        pk_bytes = b64d(payload.public_key)
        if len(pk_bytes) != 32:
            raise HTTPException(status_code=400, detail="Public key must be 32 bytes")
        stored_public_key = pk_bytes
        return {"status": "ok"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/public-key")
def clear_public_key():
    """Clear the stored public key (reset flow)."""
    global stored_public_key
    stored_public_key = None
    return {"status": "ok"}


@app.get("/api/data")
def get_data():
    """
    Return mock sensitive records encrypted with the stored public key.
    Uses libsodium SealedBox (X25519 + XSalsa20-Poly1305).
    """
    if stored_public_key is None:
        return {"status": "no_key", "items": []}

    pk = PublicKey(stored_public_key)
    box = SealedBox(pk)

    items = []
    for record in MOCK_RECORDS:
        encrypted = box.encrypt(record["value"].encode())
        items.append({
            "id": record["id"],
            "label": record["label"],
            "encrypted_value": b64e(encrypted),
        })

    return {"status": "ok", "items": items}


@app.post("/api/test/keygen")
def test_keygen(payload: KeygenTestPayload):
    """
    Derive a Curve25519 keypair server-side from (password, seed) using the same
    Argon2id parameters as the frontend. The caller can compare the returned
    public key with the one it derived independently to verify both sides agree.
    """
    try:
        seed = b64d(payload.seed)
        if len(seed) != 16:
            raise HTTPException(status_code=400, detail="Seed must be 16 bytes")
        pk, _ = deterministic_box_keypair(seed, payload.password)
        return {
            "public_key":  b64e(pk),
            "fingerprint": pk_fingerprint(pk),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
