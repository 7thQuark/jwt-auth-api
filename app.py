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
