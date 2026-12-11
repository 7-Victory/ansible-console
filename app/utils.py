"""공통 도우미: 파일을 안전하게 바꿔 쓰기, 파일 정보, Ansible 태그를 허용하는 YAML 검사"""
from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml
from fastapi import HTTPException


def write_atomic(path: Path, data: bytes, mode: int = 0o644) -> None:
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def file_info(path: Path) -> dict:
    st = path.stat()
    return {
        "name": path.name,
        "size": st.st_size,
        "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
    }


class _AnsibleYamlLoader(yaml.SafeLoader):
    """!vault, !unsafe 같은 Ansible 전용 태그가 있어도 읽을 수 있게 처리"""


_AnsibleYamlLoader.add_multi_constructor("!", lambda loader, suffix, node: None)


def validate_yaml(content: str) -> None:
    try:
        list(yaml.load_all(content, Loader=_AnsibleYamlLoader))
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f"{mark.line + 1}번째 줄 {mark.column + 1}번째 칸: " if mark else ""
        problem = getattr(e, "problem", None) or str(e)
        raise HTTPException(400, f"YAML 문법 오류 - {where}{problem}")
