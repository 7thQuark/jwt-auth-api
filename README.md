# FastAPI JWT auth with Docker Compose

[← Back to all guides: It Works On My Container](https://github.com/7thQuark/it-works-on-my-container)

Build a small auth API: sign up, log in to get a JWT, and call a protected `/me` route. Users are stored in SQLite (bcrypt-hashed passwords) on a Docker volume. You only need Docker installed.

**You'll end up with:**

```
jwt-auth-api/
├── app.py               # the FastAPI app
├── requirements.txt     # Python packages
├── Dockerfile           # how to build the app image
├── docker-compose.yml   # runs the app, SQLite file in a volume
├── .env                 # your JWT secret (never commit this)
└── .gitignore
```

## 1. Make the project folder

```bash
mkdir jwt-auth-api && cd jwt-auth-api
```

## 2. Python packages

FastAPI + uvicorn serve the API, bcrypt hashes passwords, PyJWT signs tokens. Versions are pinned so they work together.

Copy into **`requirements.txt`**:

```
fastapi==0.115.0
uvicorn==0.30.6
bcrypt==4.2.0
PyJWT==2.9.0
```

## 3. The app

Creates a `users` table on start-up and serves three routes. Passwords are never stored in plain text.

Copy into **`app.py`**:

```python
import os
import sqlite3
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

SECRET = os.environ["JWT_SECRET"]
DB_PATH = os.environ.get("DB_PATH", "/data/app.db")

app = FastAPI()
bearer = HTTPBearer(auto_error=False)


class Credentials(BaseModel):
    username: str
    password: str


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.on_event("startup")
def init_db():
    with db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username TEXT UNIQUE NOT NULL, "
            "password_hash BLOB NOT NULL)"
        )


@app.post("/signup", status_code=201)
def signup(body: Credentials):
    hashed = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt())
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (body.username, hashed),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="username already taken")
    return {"username": body.username}


@app.post("/login")
def login(body: Credentials):
    with db() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", (body.username,)
        ).fetchone()
    if not row or not bcrypt.checkpw(body.password.encode(), row["password_hash"]):
        raise HTTPException(status_code=401, detail="invalid username or password")
    payload = {
        "sub": body.username,
        "exp": datetime.now(timezone.utc) + timedelta(hours=1),
    }
    return {"access_token": jwt.encode(payload, SECRET, algorithm="HS256"), "token_type": "bearer"}


def current_user(creds: HTTPAuthorizationCredentials = Depends(bearer)):
    if creds is None:
        raise HTTPException(status_code=401, detail="missing token")
    try:
        return jwt.decode(creds.credentials, SECRET, algorithms=["HS256"])["sub"]
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="invalid or expired token")


@app.get("/me")
def me(username: str = Depends(current_user)):
    return {"username": username}
```

| Route | Does |
|---|---|
| `POST /signup` | Create a user: `{"username": "...", "password": "..."}` |
| `POST /login` | Same body; returns `{"access_token": "..."}` (valid 1 hour) |
| `GET /me` | Needs `Authorization: Bearer <token>`; returns your username |

## 4. The Dockerfile

Copy into **`Dockerfile`**:

```dockerfile
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
```

## 5. Docker Compose

Runs the app on port **8011**. The SQLite file lives in the `api_data` volume.

Copy into **`docker-compose.yml`**:

```yaml
services:
  api:
    build: .
    ports:
      - "8011:8000"
    environment:
      JWT_SECRET: ${JWT_SECRET}
      DB_PATH: /data/app.db
    volumes:
      - api_data:/data   # keeps the SQLite file when containers are recreated

volumes:
  api_data:
```

## 6. The secret

The JWT secret comes from `.env`. Use a long random value (e.g. `openssl rand -hex 32`).

Copy into **`.env`**:

```
JWT_SECRET=change-me-to-a-long-random-string
```

Keep it out of git. Copy into **`.gitignore`**:

```
.env
__pycache__/
```

> This repo ships `.env.example` instead. Start with `cp .env.example .env`.

## 7. Run it

```bash
docker compose up --build
```

Wait for `Uvicorn running on http://0.0.0.0:8000`. Interactive docs: <http://localhost:8011/docs>.

## 8. Try it

```bash
# sign up
curl -X POST localhost:8011/signup -H "Content-Type: application/json" -d '{"username":"alice","password":"s3cret"}'

# log in and keep the token in a shell variable
TOKEN=$(curl -s -X POST localhost:8011/login -H "Content-Type: application/json" -d '{"username":"alice","password":"s3cret"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# with the token: {"username":"alice"}
curl localhost:8011/me -H "Authorization: Bearer $TOKEN"

# without the token: 401
curl -i localhost:8011/me
```

## Stop and clean up

| Command | Does |
|---|---|
| `Ctrl+C` | Stop |
| `docker compose down` | Remove containers (users kept) |
| `docker compose down -v` | Remove containers **and** the user database |
