import datetime

import bcrypt
import jwt
from fastapi import Header, HTTPException

from .config import settings
from .db import db


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False


def create_token(user: dict) -> str:
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=settings.JWT_EXPIRE_MIN)
    payload = {"sub": user["_id"], "email": user["email"], "name": user["name"], "exp": exp}
    return jwt.encode(payload, settings.JWT_SECRET, algorithm="HS256")


def public_user(user: dict) -> dict:
    return {"id": user["_id"], "name": user["name"], "email": user["email"], "role": user.get("role", "analyst")}


async def current_user(authorization: str | None = Header(default=None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Sign in to continue.")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Your session expired. Sign in again.")
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid session token.")
    user = await db.users.get(payload["sub"])
    if not user:
        raise HTTPException(401, "Account not found.")
    return user
