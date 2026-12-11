"""SSH 호스트 키(fingerprint): 대상 서버 키 확인(ssh-keyscan)과 known_hosts 등록

ansible-playbook은 ssh로 접속하므로, 처음 보는 서버는 known_hosts에 키가 없어 접속이 막힙니다.
여기서 서버 키를 받아 지문을 보여 주고, 사용자가 확인한 키만 known_hosts에 적습니다.
- 등록할 때 서버 키를 다시 받아, 화면에서 확인한 지문과 같은 키만 등록합니다 (그사이 바뀐 키는 거부).
- 해시된 known_hosts 줄(|1|...)과 /etc/ssh/ssh_known_hosts도 읽어 등록 여부를 판단합니다.
- 접속 주소, 포트, 접속 방식은 ansible-inventory로 계산합니다. 그래서 vault로 암호화한 그룹 변수,
  [그룹:vars], 상위 그룹 변수까지 플레이북을 실행할 때와 똑같이 반영됩니다.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import uuid
from pathlib import Path

from fastapi import HTTPException

from .config import ADDR_RE, ANSIBLE_BIN, KNOWN_HOSTS, PB_DIR, SERVER_VAULT, log
from .inventory import has_encrypted_vars, inv_dir, load_group_vars, read_inventory
from .runner import write_secret
from .utils import write_atomic

GLOBAL_KNOWN_HOSTS = [Path("/etc/ssh/ssh_known_hosts"), Path("/etc/ssh/ssh_known_hosts2")]
KEYSCAN_TIMEOUT = 5        # 서버 하나당 응답 기다리는 시간(초)
KEYSCAN_PARALLEL = 16      # 동시에 확인하는 서버 수
TYPE_LABEL = {"ssh-ed25519": "ED25519", "ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA-384",
              "ecdsa-sha2-nistp521": "ECDSA-521", "ssh-rsa": "RSA"}
TYPE_ORDER = list(TYPE_LABEL)
LOCK = asyncio.Lock()      # known_hosts 쓰기는 한 번에 하나씩


def target_name(addr: str, port: int) -> str:
    """known_hosts에 적는 이름. 22번이 아닌 포트는 [주소]:포트"""
    return addr if port == 22 else f"[{addr}]:{port}"


def fingerprint(blob: str) -> str:
    """ssh-keygen -l과 같은 SHA256 지문"""
    digest = hashlib.sha256(base64.b64decode(blob)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _glob(pat: str) -> re.Pattern:
    """known_hosts 패턴은 *와 ?만 와일드카드 ([주소]:포트의 대괄호는 글자 그대로)"""
    return re.compile(re.escape(pat.lower()).replace(r"\*", ".*").replace(r"\?", "."))


def _field_matches(field: str, name: str) -> bool:
    """known_hosts 줄의 호스트 칸이 name과 맞는지 (해시, 쉼표 목록, 와일드카드, ! 제외 지원)"""
    if field.startswith("|1|"):
        try:
            salt, h = field[3:].split("|", 1)
            mac = hmac.new(base64.b64decode(salt), name.encode(), hashlib.sha1).digest()
            return hmac.compare_digest(mac, base64.b64decode(h))
        except (ValueError, TypeError):
            return False
    hit = False
    for pat in field.split(","):
        neg = pat.startswith("!")
        if _glob(pat.lstrip("!")).fullmatch(name.lower()):
            if neg:
                return False
            hit = True
    return hit


def _parse_line(line: str):
    """(호스트 칸, 키 종류, 키) 또는 None. 주석, @cert-authority, @revoked 줄은 건너뜀"""
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("@"):
        return None
    parts = s.split()
    if len(parts) < 3:
        return None
    return parts[0], parts[1], parts[2]


def known_keys(name: str) -> list[dict]:
    """name(주소 또는 [주소]:포트)에 대해 등록된 키 목록"""
    out = []
    for path in [KNOWN_HOSTS, KNOWN_HOSTS.with_name(KNOWN_HOSTS.name + "2"), *GLOBAL_KNOWN_HOSTS]:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            p = _parse_line(line)
            if p and _field_matches(p[0], name):
                out.append({"type": p[1], "blob": p[2], "file": str(path), "user": path == KNOWN_HOSTS})
    return out


SSH_CONNECTIONS = {"ssh", "smart", "paramiko", "paramiko_ssh"}   # known_hosts로 호스트 키를 확인하는 접속 방식


def ansible_tool(name: str) -> str:
    """ansible-playbook과 같은 곳(venv 등)에 설치된 다른 ansible 명령의 경로"""
    pb = Path(ANSIBLE_BIN)
    if pb.name.startswith("ansible-playbook") and pb.parent != Path("."):
        cand = pb.with_name(pb.name.replace("ansible-playbook", name, 1))
        if cand.exists():
            return str(cand)
    return shutil.which(name) or name


async def inventory_hostvars(d: Path, vault_password: str | None) -> dict[str, dict]:
    """ansible-inventory --list로 서버마다 최종 변수(그룹 변수, vault 변수 포함)를 계산"""
    exe = ansible_tool("ansible-inventory")
    cmd = [exe, "-i", str(d / "hosts.ini"), "--playbook-dir", str(PB_DIR), "--list"]
    secret = write_secret(f"hk-{uuid.uuid4().hex}", vault_password) if vault_password else None
    if secret:
        cmd.append(f"--vault-password-file={secret}")
    env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"}
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, cwd=PB_DIR, env=env, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            out, err = await asyncio.wait_for(proc.communicate(), 60)
        except asyncio.TimeoutError:
            proc.kill()
            raise HTTPException(500, "ansible-inventory가 60초 안에 끝나지 않았습니다.")
    except FileNotFoundError:
        raise HTTPException(500, f"'{exe}' 실행 파일을 찾을 수 없습니다. ansible-core 설치를 확인하세요.")
    finally:
        if secret:
            secret.unlink(missing_ok=True)
    if proc.returncode != 0:
        msg = [x.strip() for x in err.decode(errors="replace").splitlines() if x.strip()]
        text = " ".join(msg[-3:]).replace(str(d) + "/", "")[:400] or "알 수 없는 오류"
        raise HTTPException(400, f"인벤토리 변수를 계산하지 못했습니다: {text}")
    try:
        hostvars = json.loads(out.decode("utf-8", errors="replace"))["_meta"]["hostvars"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(500, "ansible-inventory 결과를 읽지 못했습니다.")
    return hostvars if isinstance(hostvars, dict) else {}


def _var_text(v) -> str:
    """변수 값을 글자로. 글자/숫자가 아니면(복호화 못 한 값 등) 빈 값"""
    if isinstance(v, bool) or v is None:
        return ""
    return str(v).strip() if isinstance(v, (str, int)) else ""


async def host_targets(inventory: str, vault_password: str | None = None) -> list[dict]:
    """인벤토리의 서버별 접속 주소와 포트. 같은 서버가 여러 그룹에 있으면 한 번만
    vault로 암호화한 변수가 있으면 비밀번호가 필요합니다 (서버에 vault 비밀번호 파일이 설정된 경우 제외)"""
    d = inv_dir(inventory)
    if has_encrypted_vars(d):
        if vault_password:
            load_group_vars(d, vault_password)   # 틀린 비밀번호면 여기서 403
        elif not SERVER_VAULT:
            raise HTTPException(400, {"code": "vault", "message": f"{d.name} 인벤토리에는 암호화된 변수가 있습니다. "
                                      "접속 주소와 포트를 정확히 알려면 vault 비밀번호를 입력하세요."})
    hostvars = await inventory_hostvars(d, vault_password)
    inv = read_inventory(d)
    seen, out = set(), []
    for g in inv["groups"]:
        for h in g["hosts"]:
            if h["name"] in seen:
                continue
            seen.add(h["name"])
            v = hostvars.get(h["name"]) or {}
            addr = _var_text(v.get("ansible_host")) or _var_text(v.get("ansible_ssh_host")) or h["name"]
            port_s = _var_text(v.get("ansible_port")) or _var_text(v.get("ansible_ssh_port")) or "22"
            conn = _var_text(v.get("ansible_connection")) or "ssh"
            item = {"host": h["name"], "addr": addr, "port": 22, "skip": ""}
            if conn.removeprefix("ansible.builtin.") not in SSH_CONNECTIONS:
                item["skip"] = f"SSH 접속이 아닙니다 (ansible_connection={conn})"
            elif "{{" in addr or "{{" in port_s:
                item["skip"] = "주소나 포트에 변수({{ }})가 있어 확인할 수 없습니다"
            elif not ADDR_RE.match(addr) or addr.startswith("-"):
                item["skip"] = "주소 형식이 올바르지 않습니다"
            else:
                try:
                    item["port"] = int(port_s)
                    if not 0 < item["port"] < 65536:
                        raise ValueError
                except ValueError:
                    item["skip"] = f"포트 값이 올바르지 않습니다 ({port_s})"
            out.append(item)
    return out


async def keyscan(addr: str, port: int) -> tuple[list[tuple[str, str]], str]:
    """서버가 내미는 호스트 키 [(종류, 키)]와 오류 메시지"""
    exe = shutil.which("ssh-keyscan")
    if not exe:
        return [], "콘솔 서버에 ssh-keyscan이 없습니다 (openssh-client 설치 필요)"
    try:
        proc = await asyncio.create_subprocess_exec(
            exe, "-T", str(KEYSCAN_TIMEOUT), "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", addr,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, stdin=asyncio.subprocess.DEVNULL)
        out, err = await asyncio.wait_for(proc.communicate(), KEYSCAN_TIMEOUT * 3 + 5)
    except asyncio.TimeoutError:
        proc.kill()
        return [], "응답 시간이 지났습니다"
    keys = []
    for line in out.decode(errors="replace").splitlines():
        p = _parse_line(line)
        if p and p[1] in TYPE_LABEL and (p[1], p[2]) not in keys:
            keys.append((p[1], p[2]))
    keys.sort(key=lambda k: TYPE_ORDER.index(k[0]))
    if keys:
        return keys, ""
    msg = [x.strip() for x in err.decode(errors="replace").splitlines() if x.strip() and not x.startswith("#")]
    return [], (msg[-1] if msg else "응답이 없습니다. 주소, 포트, 방화벽을 확인하세요.")[:200]


def judge(scanned: list[tuple[str, str]], known: list[dict]) -> str:
    """registered: 등록됨 / changed: 같은 종류인데 다른 키가 등록됨 / new: 미등록"""
    pairs = {(k["type"], k["blob"]) for k in known}
    known_types = {k["type"] for k in known}
    # 같은 종류의 키가 등록돼 있는데 하나도 맞지 않으면 ssh가 접속을 거부함
    if any(t in known_types and (t, b) not in pairs for t, b in scanned):
        return "changed"
    if any(k in pairs for k in scanned):
        return "registered"
    return "new"


async def scan_inventory(inventory: str, only: list[str] | None = None,
                         vault_password: str | None = None) -> list[dict]:
    targets = await host_targets(inventory, vault_password)
    if only is not None:
        targets = [t for t in targets if t["host"] in set(only)]
    sem = asyncio.Semaphore(KEYSCAN_PARALLEL)

    async def one(t: dict) -> dict:
        r = {**t, "target": target_name(t["addr"], t["port"]), "keys": [], "known": [], "status": "skip", "message": t["skip"]}
        if t["skip"]:
            return r
        known = known_keys(r["target"])
        r["known"] = [{"type": TYPE_LABEL.get(k["type"], k["type"]), "fingerprint": fingerprint(k["blob"]),
                       "file": k["file"]} for k in known if k["type"] in TYPE_LABEL]
        async with sem:
            keys, err = await keyscan(t["addr"], t["port"])
        r["keys"] = [{"type": TYPE_LABEL[k], "algo": k, "fingerprint": fingerprint(b)} for k, b in keys]
        if err:
            r["status"], r["message"] = "error", err
        else:
            r["status"] = judge(keys, known)
        return r

    return await asyncio.gather(*(one(t) for t in targets))


def _rewrite_known_hosts(target: str, new_lines: list[str]) -> None:
    """사용자 known_hosts에서 target 줄을 빼고 새 줄을 붙임. 바꾸기 전 파일은 known_hosts.old로 남김"""
    KNOWN_HOSTS.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        old = KNOWN_HOSTS.read_text(encoding="utf-8", errors="replace")
        mode = KNOWN_HOSTS.stat().st_mode & 0o777
    except FileNotFoundError:
        old, mode = "", 0o600
    kept, removed = [], 0
    for line in old.splitlines():
        p = _parse_line(line)
        if p and _field_matches(p[0], target):
            removed += 1
            continue
        kept.append(line)
    if removed:
        write_atomic(KNOWN_HOSTS.with_name(KNOWN_HOSTS.name + ".old"), old.encode("utf-8"), mode)
    text = "\n".join(kept + new_lines) + "\n"
    write_atomic(KNOWN_HOSTS, text.lstrip("\n").encode("utf-8"), mode)


async def register(inventory: str, items: list[dict], vault_password: str | None = None) -> list[dict]:
    """화면에서 확인한 지문(items: [{host, fingerprints}])의 키만 다시 받아 등록"""
    targets = {t["host"]: t for t in await host_targets(inventory, vault_password)}
    results = []
    for it in items:
        t = targets.get(it["host"])
        if not t:
            results.append({"host": it["host"], "ok": False, "message": "인벤토리에 없는 서버입니다 (저장했는지 확인하세요)"})
            continue
        if t["skip"]:
            results.append({"host": t["host"], "ok": False, "message": t["skip"]})
            continue
        keys, err = await keyscan(t["addr"], t["port"])
        approved = set(it["fingerprints"])
        keys = [(k, b) for k, b in keys if fingerprint(b) in approved]
        if not keys:
            results.append({"host": t["host"], "ok": False,
                            "message": err or "확인할 때와 서버 키가 다릅니다. 다시 확인한 뒤 등록하세요."})
            continue
        target = target_name(t["addr"], t["port"])
        async with LOCK:
            _rewrite_known_hosts(target, [f"{target} {k} {b}" for k, b in keys])
        log.info("호스트 키 등록: %s (%s) %s", t["host"], target, ", ".join(fingerprint(b) for _, b in keys))
        results.append({"host": t["host"], "ok": True, "message": f"{len(keys)}개 키를 등록했습니다"})
    return results


def known_hosts_info() -> dict:
    return {"path": str(KNOWN_HOSTS), "exists": KNOWN_HOSTS.exists(),
            "writable": os.access(KNOWN_HOSTS if KNOWN_HOSTS.exists() else KNOWN_HOSTS.parent, os.W_OK)
            if KNOWN_HOSTS.parent.exists() else True}


def check_writable() -> None:
    info = known_hosts_info()
    if not info["writable"]:
        raise HTTPException(500, f"{info['path']}에 쓸 수 없습니다. 콘솔 실행 계정의 권한을 확인하세요.")
