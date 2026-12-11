"""Ansible 변수 검사: ansible-doc에서 읽은 실제 변수 목록과 타입으로 이름/값 확인"""
from __future__ import annotations

import asyncio
import difflib
import json
import os
import re
from pathlib import Path
from typing import Any


from .config import ANSIBLE_BIN, VAR_RE, log


CORE_VARS: dict[str, dict] = {   # 플러그인 문서에 없는 핵심 변수
    "ansible_connection": {"type": "str", "choices": ["ssh", "local", "paramiko", "winrm", "psrp", "docker"]},
    "ansible_become": {"type": "bool"},
    "ansible_become_method": {"type": "str", "choices": ["sudo", "su", "doas", "pbrun", "pfexec", "pmrun", "dzdo", "ksu", "machinectl", "runas", "sesu"]},
    "ansible_become_user": {"type": "str"},
    "ansible_become_password": {"type": "str"},
    "ansible_python_interpreter": {"type": "str"},
    "ansible_shell_type": {"type": "str", "choices": ["sh", "csh", "fish", "powershell", "cmd"]},
    "ansible_shell_executable": {"type": "str"},
    "ansible_host": {"type": "str"},
    "ansible_user": {"type": "str"},
    "ansible_port": {"type": "int"},
    "ansible_password": {"type": "str"},
    "ansible_ssh_private_key_file": {"type": "str"},
    "ansible_ssh_common_args": {"type": "str"},
    "ansible_host_key_checking": {"type": "bool"},
}


KNOWN_VARS: dict[str, dict] = dict(CORE_VARS)


RESERVED_VARS = {
    "hostvars", "groups", "group_names", "inventory_hostname", "inventory_hostname_short", "inventory_dir",
    "inventory_file", "playbook_dir", "role_path", "role_name", "omit", "environment", "vars",
    "ansible_play_hosts", "ansible_play_hosts_all", "ansible_play_batch", "ansible_version", "ansible_facts",
    "ansible_check_mode", "ansible_diff_mode", "ansible_run_tags", "ansible_skip_tags", "ansible_limit",
    "ansible_loop_var", "ansible_playbook_python", "ansible_config_file", "ansible_forks", "ansible_verbosity",
    "console_artifact_dir", "console_run_id",
}


SECRET_RE = re.compile(r"(pass|password|passphrase|secret|token)$", re.I)


KEY_VARS = ("ansible_ssh_private_key_file", "ansible_private_key_file")


TRUE_SET, FALSE_SET = {"yes", "true", "on", "1", "y", "t"}, {"no", "false", "off", "0", "n", "f"}


async def load_known_vars() -> None:
    """ansible-doc로 연결/권한 상승/셸 플러그인이 받는 변수 이름, 타입, 허용 값을 모음"""
    doc_bin = str(Path(ANSIBLE_BIN).with_name("ansible-doc")) if os.sep in ANSIBLE_BIN else "ansible-doc"
    found: dict[str, dict] = {}
    for kind, plugins in (("connection", ["ssh", "local", "paramiko_ssh", "winrm", "psrp"]),
                          ("become", ["sudo", "su"]), ("shell", ["sh", "powershell"])):
        try:
            proc = await asyncio.create_subprocess_exec(
                doc_bin, "-t", kind, "-j", *plugins,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
            out, _ = await asyncio.wait_for(proc.communicate(), 60)
            data = json.loads(out or b"{}")
        except (FileNotFoundError, asyncio.TimeoutError, json.JSONDecodeError):
            continue
        for doc in data.values():
            for opt in ((doc.get("doc") or {}).get("options") or {}).values():
                t = {"integer": "int", "int": "int", "bool": "bool", "boolean": "bool", "float": "float"}.get(str(opt.get("type", "str")), "str")
                choices = [str(c) for c in opt["choices"]] if isinstance(opt.get("choices"), list) else None
                for v in opt.get("vars") or []:
                    if isinstance(v, dict) and v.get("name"):
                        found[v["name"]] = {"type": t, "choices": choices}
    KNOWN_VARS.clear()
    KNOWN_VARS.update(found)
    KNOWN_VARS.update(CORE_VARS)
    log.info("알려진 Ansible 변수 %d개를 읽었습니다.", len(KNOWN_VARS))


def key_path_ok(value: str) -> bool:
    return Path(os.path.expanduser(value)).is_file()


def check_var(name: str, value: Any, where: str) -> str | None:
    """문제가 있으면 한국어 설명을, 없으면 None. where: 'host'(평문 인벤토리) 또는 'group'(암호화된 변수)"""
    if not VAR_RE.match(name):
        return "변수 이름은 영문, 숫자, 밑줄만 쓸 수 있고 숫자로 시작할 수 없습니다."
    if name in RESERVED_VARS:
        return "Ansible이나 콘솔이 자동으로 정하는 변수라 직접 넣을 수 없습니다."
    if name == "ansible_host" and where == "host":
        return "ansible_host는 서버 옆의 ansible_host 칸에 입력하세요."
    if where == "host" and SECRET_RE.search(name):
        return "비밀번호 같은 값은 인벤토리 파일에 평문으로 저장됩니다. 변수 설정(vault 암호화)에 넣으세요."
    sval = ("true" if value else "false") if isinstance(value, bool) else "" if value is None else str(value)
    if name.startswith("ansible_"):
        spec = KNOWN_VARS.get(name)
        if spec is None:
            if re.match(r"^ansible_\w+_interpreter$", name) or name.startswith(("ansible_winrm_", "ansible_psrp_")):
                return None
            hint = difflib.get_close_matches(name, KNOWN_VARS.keys(), n=1, cutoff=0.75)
            return "Ansible에 없는 변수입니다." + (f" {hint[0]}을(를) 쓰려던 것인가요?" if hint else " 이름을 확인하세요.")
        if isinstance(value, (dict, list)):
            return None
        if spec["type"] == "int" and not re.fullmatch(r"-?\d+", sval.strip()):
            return "숫자만 입력해야 합니다."
        if name == "ansible_port" and not (1 <= int(sval) <= 65535):
            return "포트는 1에서 65535 사이여야 합니다."
        if spec["type"] == "bool" and sval.strip().lower() not in TRUE_SET | FALSE_SET:
            return "true 또는 false(예/아니오)로 입력해야 합니다."
        if spec.get("choices") and sval not in spec["choices"]:
            return f"허용되는 값이 아닙니다. 가능한 값: {', '.join(spec['choices'])}"
        if name in KEY_VARS and sval and not key_path_ok(sval):
            return "콘솔 서버에 이 키 파일이 없습니다. SSH 키 메뉴에서 키를 올린 뒤 선택하세요."
    return None
