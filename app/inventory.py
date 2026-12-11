"""인벤토리 파일(hosts.ini) 읽기/쓰기, group_vars의 ansible-vault 암호화/복호화, 이전 형식 변환"""
from __future__ import annotations

import json
import re
import shlex
import time
from pathlib import Path

import yaml
from ansible.parsing.vault import AnsibleVaultError, VaultLib, VaultSecret, is_encrypted
from fastapi import HTTPException

from .config import GROUP_RE, INV_DIR, INV_NAME_RE, log
from .utils import _AnsibleYamlLoader, write_atomic


INI_HEADER = (
    "# Ansible Console에서 관리하는 인벤토리입니다. 웹 화면에서 수정하세요.\n"
    "# 변수는 group_vars/ 폴더에 ansible-vault로 암호화되어 저장됩니다.\n\n"
)


def inv_dir(name: str, must_exist: bool = True) -> Path:
    if not INV_NAME_RE.match(name):
        # 이전 버전 실행 기록(예: production.ini)과의 호환
        p = Path(name)
        if p.suffix.lower() in (".ini", ".yml", ".yaml") and INV_NAME_RE.match(p.stem) and (INV_DIR / p.stem).is_dir():
            name = p.stem
        else:
            raise HTTPException(400, "인벤토리 이름은 영문, 숫자, '_', '-'만 쓸 수 있고 영문이나 숫자로 시작해야 합니다.")
    d = INV_DIR / name
    if must_exist and not (d / "hosts.ini").is_file():
        raise HTTPException(404, "인벤토리를 찾을 수 없습니다.")
    return d


def parse_inventory(text: str) -> dict:
    """INI 인벤토리를 그룹/서버 구조로 읽음. 화면에서 다루지 않는 내용(호스트의 다른 변수,
    [그룹:vars], [그룹:children])은 그대로 보존해서 다시 쓸 때 잃어버리지 않게 함"""
    groups: dict[str, dict] = {}
    order: list[str] = []
    vars_sections: list[dict] = []

    def group(n: str) -> dict:
        if n not in groups:
            groups[n] = {"name": n, "hosts": [], "children": []}
            order.append(n)
        return groups[n]

    mode, cur = "hosts", group("ungrouped")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            sec = m.group(1).strip()
            if sec.endswith(":vars"):
                mode = "vars"
                vars_sections.append({"header": sec, "lines": []})
            elif sec.endswith(":children"):
                mode, cur = "children", group(sec[: -len(":children")])
            else:
                mode, cur = "hosts", group(sec)
            continue
        if mode == "vars":
            vars_sections[-1]["lines"].append(line)
        elif mode == "children":
            cur["children"].append(line.split()[0])
        else:
            try:
                tokens = shlex.split(line, comments=True)
            except ValueError:
                tokens = line.split()
            if not tokens:
                continue
            host = {"name": tokens[0], "ansible_host": "", "vars": {}, "extra": []}
            for t in tokens[1:]:
                k, sep, v = t.partition("=")
                if sep and k == "ansible_host":
                    host["ansible_host"] = v
                elif sep and k:
                    host["vars"][k] = v
                else:
                    host["extra"].append(t)
            cur["hosts"].append(host)

    result = [
        groups[n] for n in order
        if not (n == "ungrouped" and not groups[n]["hosts"] and not groups[n]["children"])
    ]
    return {"groups": result, "vars_sections": vars_sections}


def render_inventory(groups: list[dict], vars_sections: list[dict]) -> str:
    out = [INI_HEADER.rstrip("\n"), ""]
    for g in groups:
        if g["hosts"] or not g["children"]:
            out.append(f"[{g['name']}]")
            for h in g["hosts"]:
                parts = [h["name"]]
                if h["ansible_host"]:
                    parts.append(f"ansible_host={h['ansible_host']}")
                parts += [shlex.quote(f"{k}={v}") for k, v in (h.get("vars") or {}).items()]
                parts += [shlex.quote(t) for t in h.get("extra", [])]
                out.append(" ".join(parts))
            out.append("")
        if g["children"]:
            out.append(f"[{g['name']}:children]")
            out += g["children"]
            out.append("")
    for sec in vars_sections:
        out.append(f"[{sec['header']}]")
        out += sec["lines"]
        out.append("")
    return "\n".join(out)


def read_inventory(d: Path) -> dict:
    return parse_inventory((d / "hosts.ini").read_text(encoding="utf-8", errors="replace"))


def group_var_files(d: Path) -> list[Path]:
    gv = d / "group_vars"
    if not gv.is_dir():
        return []
    return sorted(
        f for f in gv.iterdir()
        if f.is_file() and f.suffix in (".yml", ".yaml") and GROUP_RE.match(f.stem)
    )


def has_encrypted_vars(d: Path) -> bool:
    for f in group_var_files(d):
        with open(f, "rb") as fh:
            if is_encrypted(fh.read(64)):
                return True
    return False


def has_plaintext_vars(d: Path) -> bool:
    for f in group_var_files(d):
        with open(f, "rb") as fh:
            if not is_encrypted(fh.read(64)):
                return True
    return False


def vault_lib(password: str) -> VaultLib:
    return VaultLib([("default", VaultSecret(password.encode()))])


def load_group_vars(d: Path, password: str) -> tuple[dict[str, dict], bool]:
    """group_vars를 복호화해서 {그룹: {변수: 값}} 반환. 비밀번호가 틀리면 403"""
    vl = vault_lib(password) if password else None
    result: dict[str, dict] = {}
    encrypted_any = False
    for f in group_var_files(d):
        raw = f.read_bytes()
        if is_encrypted(raw):
            encrypted_any = True
            if not vl:
                raise HTTPException(403, "vault 비밀번호를 입력하세요.")
            try:
                raw = vl.decrypt(raw)
            except AnsibleVaultError:
                time.sleep(1)  # 무차별 대입 지연
                raise HTTPException(403, "vault 비밀번호가 맞지 않습니다.")
        try:
            data = yaml.load(raw, Loader=_AnsibleYamlLoader) or {}
        except yaml.YAMLError:
            raise HTTPException(400, f"group_vars/{f.name} 파일을 읽을 수 없습니다. YAML 형식을 확인하세요.")
        if not isinstance(data, dict):
            raise HTTPException(400, f"group_vars/{f.name}의 최상위는 '변수: 값' 형식이어야 합니다.")
        group = f.stem
        result[group] = {**result.get(group, {}), **json.loads(json.dumps(data, default=str))}
    return result, encrypted_any


def write_group_vars(d: Path, groups: dict[str, dict], password: str) -> None:
    gv = d / "group_vars"
    gv.mkdir(exist_ok=True)
    vl = vault_lib(password)
    for group, values in groups.items():
        for old in (gv / f"{group}.yaml",):  # .yaml로 된 기존 파일은 .yml로 통일
            old.unlink(missing_ok=True)
        path = gv / f"{group}.yml"
        if not values:
            path.unlink(missing_ok=True)
            continue
        plain = "---\n" + yaml.safe_dump(values, allow_unicode=True, sort_keys=False, default_flow_style=False)
        write_atomic(path, vl.encrypt(plain.encode()), 0o600)


def migrate_inventories() -> None:
    """이전 버전의 inventories/*.ini 파일을 inventories/<이름>/hosts.ini 구조로 옮김"""
    for f in list(INV_DIR.iterdir()):
        if not f.is_file() or f.name.startswith("."):
            continue
        if f.suffix.lower() in (".ini", ""):
            stem = re.sub(r"[^A-Za-z0-9_-]", "-", f.stem).strip("-") or "inventory"
            target = INV_DIR / stem
            if target.exists():
                log.warning("인벤토리 이전 건너뜀: %s (이미 %s 있음)", f.name, stem)
                continue
            target.mkdir()
            f.rename(target / "hosts.ini")
            log.info("인벤토리 이전: %s -> %s/hosts.ini", f.name, stem)
        else:
            legacy = INV_DIR / ".legacy"
            legacy.mkdir(exist_ok=True)
            f.rename(legacy / f.name)
            log.warning("YAML 인벤토리는 화면에서 편집할 수 없어 .legacy/로 옮겼습니다: %s", f.name)


def seed_inventory_example() -> None:
    """처음 설치했을 때 바로 시험해 볼 수 있는 local 인벤토리"""
    if not any(p.is_dir() and not p.name.startswith(".") for p in INV_DIR.iterdir()):
        d = INV_DIR / "local"
        (d / "group_vars").mkdir(parents=True)
        (d / "hosts.ini").write_text(INI_HEADER + "[local]\nlocalhost ansible_host=127.0.0.1\n", encoding="utf-8")
        # 처음 변수 설정을 열면 vault 비밀번호를 정하고, 저장할 때 암호화됩니다
        (d / "group_vars" / "all.yml").write_text("---\nansible_connection: local\n", encoding="utf-8")
