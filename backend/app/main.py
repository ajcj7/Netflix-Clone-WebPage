"""
StreamNest backend - step 1: health check + signup.

Run from the backend folder:
    uvicorn app.main:app --reload
Then open /docs to try the API in your browser.
"""
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path

import bcrypt
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field

DATABASE_FILE = Path(__file__).resolve().parent.parent / "users.db"
MAX_PASSWORD_BYTES = 72  # bcrypt cannot use more than 72 bytes


def get_connection():
    return sqlite3.connect(DATABASE_FILE)


def create_users_table():
    """Make the users table the first time the server starts."""
    connection = get_connection()
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.commit()
    finally:
        connection.close()


def save_user(email, password_hash):
    """Insert one user. Raises sqlite3.IntegrityError if the email already exists."""
    connection = get_connection()
    try:
        connection.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)",
            (email, password_hash),
        )
        connection.commit()
    finally:
        connection.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    create_users_table()  # runs once when the server starts
    yield


app = FastAPI(title="StreamNest API", lifespan=lifespan)

# CORS lets your front-end page call this API from another address.
# "*" is fine while learning; restrict it to your real site before going live.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class SignupRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=64)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/signup", status_code=201)
def signup(request: SignupRequest):
    email = request.email.lower()
    password_bytes = request.password.encode("utf-8")

    if len(password_bytes) > MAX_PASSWORD_BYTES:
        raise HTTPException(status_code=400, detail="Password is too long.")

    # Never store the real password - store only the hash.
    password_hash = bcrypt.hashpw(password_bytes, bcrypt.gensalt()).decode("utf-8")

    try:
        save_user(email, password_hash)
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="This email is already registered.")

    return {"message": "Account created.", "email": email}
