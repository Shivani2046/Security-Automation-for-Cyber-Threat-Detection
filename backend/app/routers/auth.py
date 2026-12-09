import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..db import db
from ..security import create_token, current_user, hash_password, public_user, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")


class RegisterIn(BaseModel):
    name: str
    email: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str


@router.post("/register")
async def register(body: RegisterIn):
    name, email, pw = body.name.strip(), body.email.strip().lower(), body.password
    if len(name) < 2:
        raise HTTPException(422, "Enter your full name.")
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid email address.")
    if len(pw) < 8 or not (re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)):
        raise HTTPException(422, "Password needs at least 8 characters, including a letter and a number.")
    if len(pw.encode()) > 72:
        raise HTTPException(422, "Password must be 72 bytes or fewer.")
    if await db.users.find_one({"email": email}):
        raise HTTPException(409, "An account with this email already exists.")
    user = await db.users.insert({"name": name, "email": email, "password_hash": hash_password(pw), "role": "analyst"})
    return {"token": create_token(user), "user": public_user(user)}


@router.post("/login")
async def login(body: LoginIn):
    user = await db.users.find_one({"email": body.email.strip().lower()})
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(401, "Email or password is incorrect.")
    return {"token": create_token(user), "user": public_user(user)}


@router.get("/me")
async def me(user=Depends(current_user)):
    return public_user(user)
