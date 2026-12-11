"""파일 탭 API: 플레이북에서 쓰는 외부 파일 올리기/내려받기/삭제"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse

from ..config import FILES_DIR
from ..utils import write_atomic


router = APIRouter()


FILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


SCRIPT_EXTS = {".py", ".sh", ".pl", ".rb", ".ps1", ".bash"}


MAX_UPLOAD = 50 * 1024 * 1024


def resolve_upload(name: str, must_exist: bool = True) -> Path:
    if not FILE_NAME_RE.match(name):
        raise HTTPException(400, "파일 이름은 영문, 숫자, 점, 밑줄, 하이픈만 쓸 수 있고 영문이나 숫자로 시작해야 합니다.")
    path = FILES_DIR / name
    if must_exist and not path.is_file():
        raise HTTPException(404, "파일을 찾을 수 없습니다.")
    return path


def upload_info(p: Path) -> dict:
    st = p.stat()
    return {"name": p.name, "size": st.st_size, "path": str(p),
            "ref": "{{ playbook_dir }}/files/" + p.name,
            "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()}


@router.get("/api/files")
def list_uploads():
    return [upload_info(p) for p in sorted(FILES_DIR.iterdir(), key=lambda p: p.name.lower())
            if p.is_file() and not p.name.startswith(".")]


@router.post("/api/files", status_code=201)
async def upload_file(request: Request, name: str, overwrite: bool = False):
    path = resolve_upload(name, must_exist=False)
    if path.exists() and not overwrite:
        raise HTTPException(409, {"code": "exists", "message": f"{name}이(가) 이미 있습니다."})
    data = await request.body()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(400, "파일이 너무 큽니다 (최대 50MB).")
    # 스크립트는 콘솔 서버에서 바로 실행할 수 있게 실행 권한을 줌
    write_atomic(path, data, 0o755 if path.suffix.lower() in SCRIPT_EXTS else 0o644)
    return upload_info(path)


@router.get("/api/files/{name}")
def download_upload(name: str):
    path = resolve_upload(name)
    return FileResponse(path, filename=path.name)


@router.delete("/api/files/{name}", status_code=204)
def delete_upload(name: str):
    resolve_upload(name).unlink()
