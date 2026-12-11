"""화면(index.html)과 콘솔 정보 API"""
from __future__ import annotations


from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse

from ..config import APP_DIR, KEY_DIR, MAX_CONCURRENT, MIN_VAULT_PW, SERVER_VAULT
from ..security import require_auth


router = APIRouter()


@router.get("/", include_in_schema=False)
def index():
    return FileResponse(APP_DIR / "static" / "index.html")


@router.get("/api/meta")
def meta(request: Request, user: str = Depends(require_auth)):
    return {
        "user": user,
        "ansible_version": request.app.state.ansible_version,
        "max_concurrent": MAX_CONCURRENT,
        "server_vault": SERVER_VAULT,
        "min_vault_password": MIN_VAULT_PW,
        "key_dir": str(KEY_DIR),
    }
