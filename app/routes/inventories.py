"""인벤토리 API: 목록/편집/이름 바꾸기/삭제, 변수 설정(vault) 열기와 저장, 알려진 변수 목록"""
from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..config import ADDR_RE, GROUP_RE, HOST_RE, INV_DIR, INV_NAME_RE, MIN_VAULT_PW
from ..inventory import group_var_files, has_encrypted_vars, has_plaintext_vars, inv_dir, load_group_vars, read_inventory, render_inventory, write_group_vars
from ..runner import ensure_not_running, rename_in_history
from ..utils import write_atomic
from ..variables import KNOWN_VARS, RESERVED_VARS, check_var


router = APIRouter()


class HostIn(BaseModel):
    name: str
    ansible_host: str = ""
    vars: dict[str, str] = {}
    extra: list[str] = []


class GroupIn(BaseModel):
    name: str
    hosts: list[HostIn] = []
    children: list[str] = []
    renamed_from: str | None = None


class RenameIn(BaseModel):
    new_name: str = Field(max_length=120)


class InventoryIn(BaseModel):
    groups: list[GroupIn] = Field(max_length=500)


class UnlockIn(BaseModel):
    password: str = Field(max_length=1024)


class VarsIn(BaseModel):
    password: str = Field(max_length=1024)
    new_password: str | None = Field(None, max_length=1024)
    groups: dict[str, dict[str, Any]]


def inventory_summary(d: Path) -> dict:
    inv = read_inventory(d)
    hosts = {h["name"] for g in inv["groups"] for h in g["hosts"]}
    st = (d / "hosts.ini").stat()
    return {
        "name": d.name,
        "hosts": len(hosts),
        "groups": len(inv["groups"]),
        "vault": has_encrypted_vars(d),
        "plaintext_vars": has_plaintext_vars(d),
        "modified": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
    }


@router.get("/api/inventories")
def list_inventories():
    return [
        inventory_summary(d)
        for d in sorted(INV_DIR.iterdir(), key=lambda p: p.name.lower())
        if d.is_dir() and INV_NAME_RE.match(d.name) and (d / "hosts.ini").is_file()
    ]


@router.get("/api/inventories/{name}")
def get_inventory(name: str):
    d = inv_dir(name)
    return {
        **inventory_summary(d),
        **read_inventory(d),
        "var_groups": [f.stem for f in group_var_files(d)],
    }


@router.put("/api/inventories/{name}")
def save_inventory(name: str, body: InventoryIn):
    d = inv_dir(name, must_exist=False)
    seen_groups: set[str] = set()
    addr_of: dict[str, str] = {}
    groups = []
    var_errors: list[dict] = []
    var_count = 0
    for g in body.groups:
        gname = g.name.strip()
        if not GROUP_RE.match(gname):
            raise HTTPException(400, f"그룹 이름 '{gname}'은(는) 쓸 수 없습니다. 영문, 숫자, 밑줄만 쓰고 숫자로 시작하지 마세요.")
        if gname == "all":
            raise HTTPException(400, "'all'은 Ansible이 모든 서버를 뜻하는 예약 이름이라 그룹 이름으로 쓸 수 없습니다.")
        if gname in seen_groups:
            raise HTTPException(400, f"그룹 '{gname}'이(가) 두 번 있습니다.")
        seen_groups.add(gname)
        hosts, seen_hosts = [], set()
        for h in g.hosts:
            hname, addr = h.name.strip(), h.ansible_host.strip()
            if not hname and not addr:
                continue  # 빈 줄
            if not HOST_RE.match(hname):
                raise HTTPException(400, f"[{gname}] 서버 이름 '{hname}'은(는) 쓸 수 없습니다.")
            if addr and not ADDR_RE.match(addr):
                raise HTTPException(400, f"[{gname}] {hname}의 ansible_host '{addr}'에 공백이나 따옴표를 쓸 수 없습니다.")
            if hname in seen_hosts:
                raise HTTPException(400, f"[{gname}] 그룹에 서버 '{hname}'이(가) 두 번 있습니다.")
            if hname in addr_of and addr_of[hname] != addr:
                raise HTTPException(400, f"서버 '{hname}'의 ansible_host가 그룹마다 다릅니다. 같은 값으로 맞추세요.")
            if any("\n" in t for t in h.extra):
                raise HTTPException(400, "잘못된 값이 있습니다.")
            hvars = {}
            for k, v in h.vars.items():
                k, v = k.strip(), str(v).strip()
                if not k and not v:
                    continue
                if "\n" in v or "\n" in k:
                    var_errors.append({"group": gname, "host": hname, "key": k, "message": "값에 줄바꿈을 쓸 수 없습니다."})
                    continue
                if not v:
                    var_errors.append({"group": gname, "host": hname, "key": k, "message": "값을 입력하세요."})
                    continue
                if msg := check_var(k, v, "host"):
                    var_errors.append({"group": gname, "host": hname, "key": k, "message": msg})
                hvars[k] = v
                var_count += 1
            seen_hosts.add(hname)
            addr_of[hname] = addr
            hosts.append({"name": hname, "ansible_host": addr, "vars": hvars, "extra": h.extra})
        children = [c for c in g.children if GROUP_RE.match(c)]
        groups.append({"name": gname, "hosts": hosts, "children": children, "renamed_from": g.renamed_from})

    if var_errors:
        raise HTTPException(400, {"code": "vars", "message": f"변수 {len(var_errors)}곳에 문제가 있어 저장하지 않았습니다.", "errors": var_errors})
    vars_sections = read_inventory(d)["vars_sections"] if (d / "hosts.ini").is_file() else []
    d.mkdir(exist_ok=True)
    write_atomic(d / "hosts.ini", render_inventory(groups, vars_sections).encode())

    # 그룹 이름을 바꾸면 암호화된 변수 파일도 같이 이름을 바꿈 (복호화 필요 없음)
    gv = d / "group_vars"
    for g in groups:
        old = g["renamed_from"]
        if old and old != g["name"] and GROUP_RE.match(old):
            src, dst = gv / f"{old}.yml", gv / f"{g['name']}.yml"
            if src.is_file() and not dst.exists():
                src.rename(dst)
    return {**get_inventory(d.name), "checked_vars": var_count}


@router.post("/api/inventories/{name}/rename")
def rename_inventory(name: str, body: RenameIn):
    src = inv_dir(name)
    new = body.new_name.strip()
    dst = inv_dir(new, must_exist=False)
    if dst.name == src.name:
        return get_inventory(src.name)
    if dst.exists():
        raise HTTPException(409, f"인벤토리 '{new}'이(가) 이미 있습니다.")
    ensure_not_running("inventory", src.name)
    src.rename(dst)
    rename_in_history("inventory", src.name, dst.name)
    return get_inventory(dst.name)


@router.delete("/api/inventories/{name}", status_code=204)
def delete_inventory(name: str):
    shutil.rmtree(inv_dir(name))


@router.post("/api/inventories/{name}/vars/unlock")
def unlock_vars(name: str, body: UnlockIn):
    d = inv_dir(name)
    initialized = has_encrypted_vars(d)
    if not initialized and len(body.password) < MIN_VAULT_PW:
        raise HTTPException(400, f"vault 비밀번호는 {MIN_VAULT_PW}자 이상이어야 합니다.")
    groups, _ = load_group_vars(d, body.password)
    return {"initialized": initialized, "groups": groups}


@router.put("/api/inventories/{name}/vars")
def save_vars(name: str, body: VarsIn):
    d = inv_dir(name)
    current, initialized = load_group_vars(d, body.password)  # 비밀번호 확인
    target_pw = body.new_password or body.password
    if len(target_pw) < MIN_VAULT_PW:
        raise HTTPException(400, f"vault 비밀번호는 {MIN_VAULT_PW}자 이상이어야 합니다.")
    var_errors = []
    for group, values in body.groups.items():
        if group != "all" and not GROUP_RE.match(group):
            raise HTTPException(400, f"그룹 이름 '{group}'이(가) 올바르지 않습니다.")
        for key, value in values.items():
            if msg := check_var(key, value, "group"):
                var_errors.append({"group": group, "key": key, "message": msg})
    if var_errors:
        raise HTTPException(400, {"code": "vars", "message": f"변수 {len(var_errors)}곳에 문제가 있어 저장하지 않았습니다.", "errors": var_errors})
    # 화면에서 보내지 않은 그룹도 새 비밀번호로 다시 암호화되도록 합침
    write_group_vars(d, {**current, **body.groups}, target_pw)
    return get_inventory(d.name)


@router.get("/api/vars/known")
def known_vars():
    return {"vars": KNOWN_VARS, "reserved": sorted(RESERVED_VARS)}
