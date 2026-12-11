"""SSH 키 API: 개인 키 올리기(형식/암호 검사)/목록/삭제"""
from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..config import INV_DIR, KEY_DIR
from ..utils import write_atomic


router = APIRouter()


KEY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class KeyIn(BaseModel):
    name: str = Field(max_length=64)
    content: str = Field(max_length=64_000)


def inspect_key(data: bytes) -> dict:
    """개인 키를 읽어 종류, 지문, 공개 키를 구함. 암호가 걸렸거나 형식이 틀리면 400"""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as ser
    if data.lstrip().startswith((b"ssh-", b"ecdsa-")):
        raise HTTPException(400, "공개 키(.pub)입니다. 서버에 접속할 때 쓰는 개인 키를 올리세요.")
    try:
        if b"OPENSSH PRIVATE KEY" in data:
            key = ser.load_ssh_private_key(data, password=None)
        else:
            key = ser.load_pem_private_key(data, password=None)
    except TypeError:
        raise HTTPException(400, "암호(passphrase)가 걸린 키입니다. Ansible은 실행 중에 키 암호를 입력할 수 없으니 암호 없는 키를 올리세요.")
    except UnsupportedAlgorithm:
        raise HTTPException(400, "암호가 걸렸거나 지원하지 않는 형식의 키입니다. 암호 없는 OpenSSH/PEM 개인 키를 올리세요.")
    except ValueError:
        raise HTTPException(400, "개인 키 형식이 아닙니다. '-----BEGIN ... PRIVATE KEY-----'로 시작하는 파일을 올리세요.")
    pub = key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    kind, b64 = pub.split()[:2]
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(b64)).digest()).decode().rstrip("=")
    return {"type": kind.replace("ssh-", ""), "bits": getattr(key, "key_size", None), "fingerprint": fp, "public_key": pub}


def key_usage() -> dict[str, list[str]]:
    """평문 인벤토리 파일에서 어떤 키를 쓰는지 (암호화된 변수는 비밀번호 없이 볼 수 없어 제외)"""
    usage: dict[str, list[str]] = {}
    for d in INV_DIR.iterdir():
        f = d / "hosts.ini"
        if d.is_dir() and f.is_file():
            text = f.read_text(encoding="utf-8", errors="replace")
            for k in KEY_DIR.iterdir():
                if str(k) in text:
                    usage.setdefault(k.name, []).append(d.name)
    return usage


@router.get("/api/keys")
def list_keys():
    usage, out = key_usage(), []
    for k in sorted(KEY_DIR.iterdir(), key=lambda p: p.name.lower()):
        if not k.is_file() or k.name.startswith("."):
            continue
        try:
            info = inspect_key(k.read_bytes())
        except HTTPException as e:
            info = {"type": "?", "bits": None, "fingerprint": "", "public_key": "", "error": e.detail}
        out.append({"name": k.name, "path": str(k), **info, "used_in": usage.get(k.name, []),
                    "created": datetime.fromtimestamp(k.stat().st_mtime, timezone.utc).isoformat()})
    return out


@router.post("/api/keys", status_code=201)
def upload_key(body: KeyIn):
    name = body.name.strip()
    if not KEY_NAME_RE.match(name):
        raise HTTPException(400, "키 이름은 영문, 숫자, 점, 밑줄, 하이픈만 쓸 수 있고 영문이나 숫자로 시작해야 합니다.")
    path = KEY_DIR / name
    if path.exists():
        raise HTTPException(409, f"키 '{name}'이(가) 이미 있습니다. 다른 이름을 쓰세요.")
    data = body.content.replace("\r\n", "\n").strip().encode() + b"\n"   # OpenSSH는 끝 줄바꿈이 필요
    info = inspect_key(data)
    write_atomic(path, data, 0o600)
    return {"name": name, "path": str(path), **info, "used_in": []}


@router.delete("/api/keys/{name}", status_code=204)
def delete_key(name: str):
    if not KEY_NAME_RE.match(name) or not (KEY_DIR / name).is_file():
        raise HTTPException(404, "키를 찾을 수 없습니다.")
    (KEY_DIR / name).unlink()
