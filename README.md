# LibSodium E2E Encryption Demo

End-to-end encryption demo: the backend encrypts data with a user's public key,
and only the browser can decrypt it using the private key derived from a password.

## How it works

```
Password + seed (server)
        │
        ▼  Argon2id  (libsodium / PyNaCl — identical params)
        │
  Curve25519 keypair
        │
   ┌────┴────┐
   │         │
  sk        pk ──► sent to backend
(browser)          │
                   ▼
             SealedBox.encrypt(record)
                   │
                   ▼
             encrypted blob ──► sent to frontend
                                      │
                                      ▼
                               SealedBox.open(sk, pk)
                                      │
                                      ▼
                               plaintext in browser
```

- **Private key never leaves the browser** — stored in `localStorage` after derivation.
- Keypair is **deterministic**: same password + same seed → same keypair every time.
- Backend only ever sees the public key.

## Stack

| Side | Technology |
|---|---|
| Frontend | React + Vite, **libsodium-wrappers-sumo** |
| Backend | FastAPI (Python), **PyNaCl** |
| KDF | Argon2id (`OPSLIMIT_MODERATE` / `MEMLIMIT_MODERATE`) |
| Encryption | X25519 + XSalsa20-Poly1305 (SealedBox) |

## Run locally

**Backend**
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload
# → http://localhost:8000
```

**Frontend**
```bash
cd frontend
npm install
npm run dev
# → http://localhost:5173
```

## Deploy (Render — monorepo)

The root `render.yaml` defines both services.

1. Push this repo to GitHub.
2. Render → **New → Blueprint** → connect the repo.
3. After the backend deploys, copy its URL and set:
   - `VITE_API_URL` on the frontend service (triggers a rebuild)
   - `ALLOWED_ORIGINS` on the backend service
4. Copy `frontend/.env.example` → `frontend/.env` for local overrides.

## API endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/seed` | Returns the 16-byte Argon2id salt (base64url) |
| `POST` | `/api/public-key` | Stores the client's Curve25519 public key |
| `DELETE` | `/api/public-key` | Clears the stored key (reset) |
| `GET` | `/api/data` | Returns mock records encrypted with the stored key |
| `POST` | `/api/test/keygen` | Derives a keypair server-side for cross-check comparison |
