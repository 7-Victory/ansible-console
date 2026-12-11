"""플레이북 API: 목록/읽기/저장/삭제, 태그 목록 (이름은 바꿀 수 없음: 실행 기록, 템플릿, CVE 연결이 이름을 기준으로 함)"""
from __future__ import annotations


import yaml
from fastapi import APIRouter
from pydantic import BaseModel, Field

from ..db import db
from ..playbooks import collect_tags, playbook_files, playbook_has_error, playbook_info, playbook_name, resolve_playbook
from ..utils import _AnsibleYamlLoader, validate_yaml, write_atomic


router = APIRouter()


class FileBody(BaseModel):
    content: str = Field(max_length=2_000_000)


@router.get("/api/playbooks")
def list_playbooks():
    files = playbook_files()
    activity: dict[str, list] = {}
    with db() as conn:
        for r in conn.execute("SELECT id, playbook, status, created_at FROM runs ORDER BY created_at DESC LIMIT 3000"):
            lst = activity.setdefault(r["playbook"], [])
            if len(lst) < 10:
                lst.append({"id": r["id"], "status": r["status"], "created_at": r["created_at"]})
    return [
        {**playbook_info(p), "yaml_error": playbook_has_error(p),
         "activity": list(reversed(activity.get(playbook_name(p), [])))}
        for p in files
    ]


@router.get("/api/playbooks/{name:path}/tags")
def playbook_tags(name: str):
    """플레이북 파일에 적힌 태그 목록 (roles 안의 태그는 포함하지 않음)"""
    path = resolve_playbook(name)
    found: set[str] = set()
    try:
        for doc in yaml.load_all(path.read_text(encoding="utf-8", errors="replace"), Loader=_AnsibleYamlLoader):
            collect_tags(doc, found)
    except yaml.YAMLError:
        pass
    return sorted(found)


@router.get("/api/playbooks/{name:path}")
def read_playbook(name: str):
    path = resolve_playbook(name)
    return {**playbook_info(path), "content": path.read_text(encoding="utf-8", errors="replace")}


@router.put("/api/playbooks/{name:path}")
def save_playbook(name: str, body: FileBody):
    path = resolve_playbook(name, must_exist=False)
    validate_yaml(body.content)
    write_atomic(path, body.content.encode())
    return playbook_info(path)


@router.delete("/api/playbooks/{name:path}", status_code=204)
def delete_playbook(name: str):
    resolve_playbook(name).unlink()
