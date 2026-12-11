"""웹 로그인(Basic 인증), 서버에 저장하는 비밀값(예약/CVE용 vault 비밀번호) 암호화"""
from __future__ import annotations

import secrets

from fastapi import Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from .config import PASSWORD, SCHED_KEY, USERNAME
from .db import kv_get, kv_set
from .utils import write_atomic


security = HTTPBasic()


def require_auth(cred: HTTPBasicCredentials = Depends(security)) -> str:
    ok_user = secrets.compare_digest(cred.username.encode(), USERNAME.encode())
    ok_pass = secrets.compare_digest(cred.password.encode(), PASSWORD.encode())
    if not (ok_user and ok_pass):
        raise HTTPException(401, "인증 실패", headers={"WWW-Authenticate": "Basic"})
    return cred.username


def sched_fernet():
    from cryptography.fernet import Fernet
    if not SCHED_KEY.exists():
        write_atomic(SCHED_KEY, Fernet.generate_key(), 0o600)
    return Fernet(SCHED_KEY.read_bytes())


def secret_get(key: str) -> str | None:
    token = kv_get(key)
    if not token:
        return None
    try:
        return sched_fernet().decrypt(token.encode()).decode()
    except Exception:  # noqa: BLE001
        return None


def secret_set(key: str, value: str | None) -> None:
    kv_set(key, sched_fernet().encrypt(value.encode()).decode() if value else None)
