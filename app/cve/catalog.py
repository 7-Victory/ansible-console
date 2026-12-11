"""CVE 점검 대상 제품 목록, NVD 제품(CPE)과의 연결표, 점검 스크립트와 플레이북 만들기"""
from __future__ import annotations

import hashlib
import json
import os
import re


from ..config import APP_DIR, CVE_PB_DIR, CVE_PB_FOLDER, FILES_DIR, PB_DIR, PB_EXTS, log
from ..db import db, kv_get, kv_set
from ..utils import write_atomic


CVE_DIR = APP_DIR / "cve"


PRODUCT_LABEL = {
    "os": "Linux 배포판", "kernel": "Linux 커널", "java": "Java", "php": "PHP", "nodejs": "Node.js",
    "python": "Python", "nginx": "Nginx", "httpd": "Apache HTTP Server", "tomcat": "Apache Tomcat",
    "mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL", "windows": "Windows",
}


# 점검 플레이북 묶음 (스크립트 인자 이름) -> 그 플레이북이 확인하는 제품
CVE_GROUPS = {
    "linux": ["os", "kernel"], "java": ["java"], "php": ["php"], "nodejs": ["nodejs"], "python": ["python"],
    "nginx": ["nginx"], "httpd": ["httpd"], "tomcat": ["tomcat"], "mysql": ["mysql"], "mariadb": ["mariadb"],
    "postgresql": ["postgresql"], "windows": ["windows"],
}


GROUP_LABEL = {"linux": "Linux (OS, 커널)", "windows": "Windows (OS)", "httpd": "Apache HTTP Server", **{g: PRODUCT_LABEL[g] for g in
               ("java", "php", "nodejs", "python", "nginx", "tomcat", "mysql", "mariadb", "postgresql")}}


# 플레이북 이름 (CVE 폴더 안). 예: "cve/cve-check-java.yml"
GROUP_FILE = {g: f"{CVE_PB_FOLDER}/cve-check-{'apache-httpd' if g == 'httpd' else g}.yml" for g in CVE_GROUPS}


SCAN_ALL_FILE = f"{CVE_PB_FOLDER}/cve-scan-all.yml"


PRODUCT_GROUP = {p: g for g, ps in CVE_GROUPS.items() for p in ps}


# NVD CPE (vendor, product) -> 콘솔 제품
CPE_MAP = {
    ("linux", "linux_kernel"): "kernel",
    ("redhat", "enterprise_linux"): "os", ("redhat", "enterprise_linux_server"): "os",
    ("canonical", "ubuntu_linux"): "os", ("debian", "debian_linux"): "os", ("centos", "centos"): "os",
    ("rockylinux", "rocky_linux"): "os", ("rocky", "rocky_linux"): "os", ("almalinux", "almalinux"): "os",
    ("oracle", "linux"): "os", ("fedoraproject", "fedora"): "os", ("amazon", "linux_2"): "os",
    ("amazon", "linux_2023"): "os", ("suse", "linux_enterprise_server"): "os",
    ("oracle", "jdk"): "java", ("oracle", "jre"): "java", ("oracle", "openjdk"): "java",
    ("eclipse", "temurin"): "java", ("azul", "zulu"): "java", ("amazon", "corretto"): "java",
    ("php", "php"): "php",
    ("nodejs", "node.js"): "nodejs",
    ("python", "python"): "python",
    ("f5", "nginx"): "nginx", ("nginx", "nginx"): "nginx", ("f5", "nginx_open_source"): "nginx",
    ("f5", "nginx_plus"): "nginx",
    ("apache", "http_server"): "httpd",
    ("apache", "tomcat"): "tomcat",
    ("oracle", "mysql"): "mysql", ("oracle", "mysql_server"): "mysql", ("mysql", "mysql"): "mysql",
    ("mariadb", "mariadb"): "mariadb",
    ("postgresql", "postgresql"): "postgresql",
}


# Windows 운영체제 CPE (microsoft:windows_server_2019, windows_10_22h2, windows_11_23h2 등) -> windows
WINDOWS_CPE_RE = re.compile(r"^windows_(server_\d{4}(_\w+)?|server_\d{4}|server_\w+|1[01]_\w+|10|11|8\.1|7|rt_8\.1)$")


def cpe_category(vendor: str, product: str) -> str | None:
    """NVD CPE 제품 -> 콘솔 제품 (기본 점검 플레이북이 없으면 None)"""
    if vendor == "microsoft" and WINDOWS_CPE_RE.match(product or ""):
        return "windows"
    return CPE_MAP.get((vendor, product))


# 인벤토리 그룹 이름에 이 글자가 들어간 그룹(대소문자 무관)의 서버는 Windows용 점검 스크립트(cve_detect.ps1)로 점검.
# 그 밖의 서버(그룹 이름에 linux가 들어간 그룹, 표시가 없는 그룹)는 리눅스용(cve_detect.sh)으로 점검
WINDOWS_GROUP_WORD = "window"


OS_FAMILY = {   # 운영체제 CPE -> /etc/os-release의 ID
    ("redhat", "enterprise_linux"): {"rhel", "centos", "rocky", "almalinux", "ol"},
    ("redhat", "enterprise_linux_server"): {"rhel"},
    ("canonical", "ubuntu_linux"): {"ubuntu"}, ("debian", "debian_linux"): {"debian"},
    ("centos", "centos"): {"centos"}, ("rockylinux", "rocky_linux"): {"rocky"}, ("rocky", "rocky_linux"): {"rocky"},
    ("almalinux", "almalinux"): {"almalinux"}, ("oracle", "linux"): {"ol"}, ("fedoraproject", "fedora"): {"fedora"},
    ("amazon", "linux_2"): {"amzn"}, ("amazon", "linux_2023"): {"amzn"}, ("suse", "linux_enterprise_server"): {"sles"},
}



# 결과 저장(콘솔 서버) 작업의 vars에 넣는 줄. 인벤토리에 ansible_become: true가 있어도 콘솔 서버에서는 sudo를 쓰지 않게 함
# (결과 폴더는 콘솔 실행 계정 소유라 root가 필요 없고, sudo 비밀번호가 없으면 "sudo: a password is required"로 실패함)
# become: 키워드는 인벤토리 변수(ansible_become)보다 우선순위가 낮아 소용없으므로, 작업 변수로 덮어씀
BECOME_LINE = "        ansible_become: false   # 콘솔 서버의 결과 폴더에 쓰므로 sudo 필요 없음 (인벤토리 설정보다 우선)\n"


# 서버마다 찾은 제품과 버전을 실행 로그에 보여 주는 작업 (결과 파일과 별개로 사람이 보는 용도)
DEBUG_TASK = r"""    - name: 찾은 제품과 버전 (로그 확인용)
      ansible.builtin.debug:
        msg: >-
          {{ ((cve_result.lines | select('match', '^P[|]') | map('regex_replace', '^P[|]([^|]*)[|]([^|]*)[|]([^|]*).*$', '\1 \2 (\3)') | list) or ['찾은 제품이 없습니다.']) if (cve_result.ok | bool) else ('점검 실패: ' ~ cve_result.msg) }}

"""


# 콘솔이 만든 플레이북 표시 (업데이트 때 알아보는 데 씀)
PLAYBOOK_MARK = "generated-by: ansible-console cve v2"

CVE_SCRIPT_OLD_HASHES = {   # 이전에 배포한 점검 스크립트 (자동 업데이트 대상)
    "dfdc2a4b10f1b920efdd80ba4830fd704e7a0f105eb5e14595dbb7fce681e9ea",
}


# 예전에 플레이북 폴더 바로 아래에 두던 CVE 플레이북: 콘솔이 만든 cve-*.yml, "플레이북 작성"으로 만든 check-cve-*.yml
_OLD_CVE_PB_RE = re.compile(r"^(cve-.+|check-cve-\d{4}-\d+.*)$", re.I)


def prepare_cve_folder() -> None:
    """CVE 폴더를 만들고, 예전 위치(플레이북 폴더 바로 아래)의 CVE 플레이북을 내용 그대로 옮김.
    실행 기록, 템플릿, 업데이트 판단용 해시도 새 이름으로 이어 줌. 같은 이름이 이미 있으면 옮기지 않음"""
    CVE_PB_DIR.mkdir(parents=True, exist_ok=True)
    link = CVE_PB_DIR / "files"   # 점검 스크립트(files/cve_detect.sh)를 플레이북 폴더의 files/에서 함께 씀
    if not link.exists() and not link.is_symlink():
        os.symlink(os.path.relpath(FILES_DIR, CVE_PB_DIR), link)
    for src in sorted(PB_DIR.iterdir()):
        if not src.is_file() or src.suffix.lower() not in PB_EXTS or not _OLD_CVE_PB_RE.match(src.name):
            continue
        old, new = src.name, f"{CVE_PB_FOLDER}/{src.name}"
        dst = PB_DIR / new
        if dst.exists():
            log.warning("CVE 폴더에 같은 이름의 파일이 있어 %s를 옮기지 않았습니다.", src)
            continue
        with db() as conn:
            if conn.execute("SELECT 1 FROM runs WHERE playbook=? AND status IN ('queued','running')", (old,)).fetchone():
                continue   # 실행 중이면 다음 시작 때 옮김 (콘솔 시작 때는 보통 없음)
            src.rename(dst)
            conn.execute("UPDATE runs SET playbook=?, options=json_set(options, '$.playbook', ?) WHERE playbook=?",
                         (new, new, old))
            conn.execute("UPDATE templates SET playbook=? WHERE playbook=?", (new, old))
        h = kv_get(f"cve.pb_hash.{old}")
        if h:
            kv_set(f"cve.pb_hash.{new}", h)
        log.info("CVE 플레이북을 CVE 폴더로 옮겼습니다: %s -> %s", old, new)
    # 이전 버전은 CVE 폴더 플레이북의 실행 기록을 폴더 없이("cve-check-java.yml") 저장했음 -> "cve/..."로 고침
    with db() as conn:
        for (name,) in conn.execute("SELECT DISTINCT playbook FROM runs WHERE playbook NOT LIKE '%/%'").fetchall():
            if not (PB_DIR / name).exists() and (CVE_PB_DIR / name).is_file():
                new = f"{CVE_PB_FOLDER}/{name}"
                conn.execute("UPDATE runs SET playbook=?, options=json_set(options, '$.playbook', ?) WHERE playbook=?",
                             (new, new, name))


def seed_cve_files() -> None:
    """점검 스크립트(플레이북 폴더의 files/)와 점검 플레이북(CVE 폴더)을 만듦. 이미 있으면 (사용자가 고쳤을 수 있으므로) 그대로 둠"""
    prepare_cve_folder()
    # 리눅스용(cve_detect.sh)과 Windows용(cve_detect.ps1) 점검 스크립트
    for fname, hkey, old_hashes in (("cve_detect.sh", "cve.script_hash", CVE_SCRIPT_OLD_HASHES),
                                    ("cve_detect.ps1", "cve.script_hash.ps1", set())):
        script = FILES_DIR / fname
        shipped = (CVE_DIR / fname).read_bytes()
        new_hash = hashlib.sha256(shipped).hexdigest()
        if not script.exists():
            write_atomic(script, shipped, 0o755)
            kv_set(hkey, new_hash)
            continue
        cur = hashlib.sha256(script.read_bytes()).hexdigest()
        # 콘솔이 넣은 그대로(사용자가 고치지 않음)라면 새 버전으로 바꿈. 사용자가 고쳤으면 그대로 둠
        if cur != new_hash and (cur == kv_get(hkey) or cur in old_hashes):
            write_atomic(script, shipped, 0o755)
            kv_set(hkey, new_hash)
            log.info("CVE 점검 스크립트를 새 버전으로 바꿨습니다: %s", script)
        elif cur != new_hash:
            log.warning("CVE 점검 스크립트 %s를 직접 고쳐 쓰고 있어 새 버전으로 바꾸지 않았습니다. "
                        "새 버전은 %s에 있습니다.", script, CVE_DIR / fname)
    books = {GROUP_FILE[g]: (f"CVE 점검 - {GROUP_LABEL[g]}", [g]) for g in CVE_GROUPS}
    books[SCAN_ALL_FILE] = ("CVE 점검 - 전체 제품 (리눅스, Windows, Java, PHP, Node.js, Python, Nginx, Apache, "
                            "Tomcat, MySQL, MariaDB, PostgreSQL)", list(CVE_GROUPS))
    for name, (title, groups) in books.items():
        p = PB_DIR / name
        text = cve_playbook(title, groups)
        if not p.exists():
            p.write_text(text, encoding="utf-8")
            continue
        cur = p.read_text(encoding="utf-8")
        if cur == text:
            continue
        # 콘솔이 만든 이전 버전 그대로라면 새 버전으로 바꿈 (사용자가 고친 파일은 그대로 둠)
        if cur in old_playbooks(name, title, groups) or (PLAYBOOK_MARK in cur and
                                                       hashlib.sha256(cur.encode()).hexdigest()
                                                       == kv_get(f"cve.pb_hash.{name}")):
            write_atomic(p, text.encode("utf-8"), 0o644)
            log.info("CVE 점검 플레이북을 새 버전으로 바꿨습니다: %s", p)
        else:
            log.warning("CVE 점검 플레이북 %s를 직접 고쳐 쓰고 있어 새 버전으로 바꾸지 않았습니다. "
                        "파일을 지우고 콘솔을 다시 시작하면 새 버전이 만들어집니다.", p)
    for name, (title, groups) in books.items():   # 새로 만든 파일도 해시를 기록해 다음 업데이트 때 알아봄
        p = PB_DIR / name
        if p.exists() and p.read_text(encoding="utf-8") == cve_playbook(title, groups):
            kv_set(f"cve.pb_hash.{name}", hashlib.sha256(p.read_bytes()).hexdigest())


def old_playbooks(name: str, title: str, groups: list[str]) -> list[str]:
    """콘솔이 예전에 만든 버전들 (고치지 않았으면 새 버전으로 바꿈)
    v1(템플릿 오류), v2(리눅스만, become: false 줄과 로그 확인용 작업이 차례로 더해짐)"""
    v2 = _cve_playbook_v2(title, groups)
    out = [_cve_playbook_v1(title, groups), v2, v2.replace(DEBUG_TASK, ""), v2.replace(DEBUG_TASK, "").replace(BECOME_LINE, "")]
    if name == SCAN_ALL_FILE:   # 전체 점검은 Windows가 더해지기 전의 제목과 제품 목록으로도 비교
        t = title.replace("리눅스, Windows, ", "리눅스, ")
        g = [x for x in groups if x != "windows"]
        v2 = _cve_playbook_v2(t, g)
        out += [_cve_playbook_v1(t, g), v2, v2.replace(DEBUG_TASK, ""), v2.replace(DEBUG_TASK, "").replace(BECOME_LINE, "")]
    return out


def cve_playbook(title: str, groups: list[str]) -> str:
    return f'''---
# {title}
# Ansible Console의 CVE 취약점 메뉴가 사용하는 점검 플레이북입니다.
#  - 인벤토리 그룹 이름에 "{WINDOWS_GROUP_WORD}"가 들어간 그룹(대소문자 무관, 예: windows_web)의 서버는 Windows용 점검 스크립트
#    (files/cve_detect.ps1)로, 나머지 서버(예: linux_was)는 리눅스용 점검 스크립트(files/cve_detect.sh)로 점검합니다.
#  - 리눅스: 대상 서버에 Python이 없어도 동작합니다 (script 모듈은 셸 스크립트를 보내 /bin/sh로 실행).
#  - Windows: PowerShell 3.0 이상. 인벤토리에 접속 방식(ansible_connection: winrm 또는 psrp, ssh라면 ansible_shell_type: powershell)이
#    설정되어 있어야 합니다.
#  - 서비스를 재시작하거나 설정을 바꾸지 않고, 버전 정보와 설치 목록 조회만 합니다.
#  - 스크립트는 가장 낮은 CPU 우선순위로 돌고 명령마다 10초 제한이 있습니다.
#  - 동시에 점검하는 서버 수는 forks(기본 5대)로 제한됩니다.
#  - 결과는 콘솔이 읽는 결과 파일(cve_scan.json)로 저장됩니다. 파일 이름과 형식은 바꾸지 마세요.
# {PLAYBOOK_MARK}
- name: "{title}"
  hosts: all
  gather_facts: false
  vars:
    cve_products: {json.dumps(groups)}
    cve_windows: "{{{{ group_names | select('search', '{WINDOWS_GROUP_WORD}', ignorecase=true) | list | length > 0 }}}}"
  tasks:
    - name: 설치된 제품과 버전 확인 - 리눅스 (읽기 전용)
      ansible.builtin.script:
        cmd: "cve_detect.sh {{{{ cve_products | join(' ') }}}}"
        executable: /bin/sh
      register: cve_out_linux
      when: not (cve_windows | bool)
      changed_when: false
      failed_when: false
      ignore_errors: true          # 접속 도구 오류 등으로 실패해도 다음 서버 결과 저장은 계속
      ignore_unreachable: true

    - name: 설치된 제품과 버전 확인 - Windows (읽기 전용)
      ansible.builtin.script:
        cmd: "cve_detect.ps1 {{{{ cve_products | join(' ') }}}}"
      register: cve_out_windows
      when: cve_windows | bool
      changed_when: false
      failed_when: false
      ignore_errors: true
      ignore_unreachable: true

    - name: 서버별 결과 정리 (콘솔 서버에서 처리)
      vars:
        cve_out: "{{{{ cve_out_windows if (cve_windows | bool) else cve_out_linux }}}}"
      ansible.builtin.set_fact:
        cve_result:
          ok: "{{{{ (cve_out.rc | default(-1)) == 0 and not (cve_out.unreachable | default(false)) }}}}"
          lines: "{{{{ cve_out.stdout_lines | default([]) | select('match', '^[PD][|]') | list }}}}"
          msg: "{{{{ cve_out.msg | default('') | string | truncate(300) }}}}"

{DEBUG_TASK}    - name: 결과 저장 (콘솔 서버)
      delegate_to: localhost
      run_once: true
      vars:
{BECOME_LINE}        ansible_connection: local
        ansible_shell_type: sh     # Windows 서버의 접속 설정이 콘솔 서버 작업에 섞이지 않게
        ansible_python_interpreter: "{{{{ ansible_playbook_python }}}}"
        cve_hosts: "{{{{ ansible_play_hosts_all }}}}"
        cve_failed: {{ok: false, lines: [], msg: "점검 작업이 실패했습니다. 실행 로그를 확인하세요."}}
        cve_results: "{{{{ ansible_play_hosts_all | map('extract', hostvars) | map(attribute='cve_result', default=cve_failed) | list }}}}"
      ansible.builtin.copy:
        dest: "{{{{ console_artifact_dir | default('/tmp') }}}}/cve_scan.json"
        mode: "0644"
        content: "{{{{ {{'products': cve_products, 'hosts': dict(cve_hosts | zip(cve_results))}} | to_json }}}}"
'''


def _cve_playbook_v2(title: str, groups: list[str]) -> str:
    """리눅스만 점검하던 버전. 고치지 않은 기존 파일을 알아보는 데만 씀"""
    return f'''---
# {title}
# Ansible Console의 CVE 취약점 메뉴가 사용하는 점검 플레이북입니다.
#  - 대상 서버에 Python이 없어도 동작합니다 (script 모듈은 셸 스크립트를 보내 /bin/sh로 실행).
#  - 서비스를 재시작하거나 설정을 바꾸지 않고, 버전 출력과 패키지 DB 조회만 합니다.
#  - 스크립트는 가장 낮은 CPU/디스크 우선순위로 돌고 명령마다 10초 제한이 있습니다.
#  - 동시에 점검하는 서버 수는 forks(기본 5대)로 제한됩니다.
#  - 결과는 콘솔이 읽는 결과 파일(cve_scan.json)로 저장됩니다. 파일 이름과 형식은 바꾸지 마세요.
# {PLAYBOOK_MARK}
- name: "{title}"
  hosts: all
  gather_facts: false
  vars:
    cve_products: {json.dumps(groups)}
  tasks:
    - name: 설치된 제품과 버전 확인 (읽기 전용)
      ansible.builtin.script:
        cmd: "cve_detect.sh {{{{ cve_products | join(' ') }}}}"
        executable: /bin/sh
      register: cve_out
      changed_when: false
      failed_when: false
      ignore_errors: true          # 접속 도구 오류 등으로 실패해도 다음 서버 결과 저장은 계속
      ignore_unreachable: true

    - name: 서버별 결과 정리 (콘솔 서버에서 처리)
      ansible.builtin.set_fact:
        cve_result:
          ok: "{{{{ (cve_out.rc | default(-1)) == 0 and not (cve_out.unreachable | default(false)) }}}}"
          lines: "{{{{ cve_out.stdout_lines | default([]) | select('match', '^[PD][|]') | list }}}}"
          msg: "{{{{ cve_out.msg | default('') | string | truncate(300) }}}}"

{DEBUG_TASK}    - name: 결과 저장 (콘솔 서버)
      delegate_to: localhost
      run_once: true
      vars:
{BECOME_LINE}        ansible_python_interpreter: "{{{{ ansible_playbook_python }}}}"
        cve_hosts: "{{{{ ansible_play_hosts_all }}}}"
        cve_failed: {{ok: false, lines: [], msg: "점검 작업이 실패했습니다. 실행 로그를 확인하세요."}}
        cve_results: "{{{{ ansible_play_hosts_all | map('extract', hostvars) | map(attribute='cve_result', default=cve_failed) | list }}}}"
      ansible.builtin.copy:
        dest: "{{{{ console_artifact_dir | default('/tmp') }}}}/cve_scan.json"
        mode: "0644"
        content: "{{{{ {{'products': cve_products, 'hosts': dict(cve_hosts | zip(cve_results))}} | to_json }}}}"
'''


def _cve_playbook_v1(title: str, groups: list[str]) -> str:
    """첫 버전(Ansible 2.16/2.18에서 템플릿 오류). 고치지 않은 기존 파일을 알아보는 데만 씀"""
    return f'''---
# {title}
# Ansible Console의 CVE 취약점 메뉴가 사용하는 점검 플레이북입니다.
#  - 대상 서버에 Python이 없어도 동작합니다 (script 모듈은 셸 스크립트를 보내 /bin/sh로 실행).
#  - 서비스를 재시작하거나 설정을 바꾸지 않고, 버전 출력과 패키지 DB 조회만 합니다.
#  - 스크립트는 가장 낮은 CPU/디스크 우선순위로 돌고 명령마다 10초 제한이 있습니다.
#  - 동시에 점검하는 서버 수는 forks(기본 5대)로 제한됩니다.
#  - 결과는 콘솔이 읽는 결과 파일(cve_scan.json)로 저장됩니다. 파일 이름과 형식은 바꾸지 마세요.
- name: "{title}"
  hosts: all
  gather_facts: false
  vars:
    cve_products: {json.dumps(groups)}
  tasks:
    - name: 설치된 제품과 버전 확인 (읽기 전용)
      ansible.builtin.script:
        cmd: "cve_detect.sh {{{{ cve_products | join(' ') }}}}"
        executable: /bin/sh
      register: cve_out
      changed_when: false
      failed_when: false
      ignore_unreachable: true

    - name: 결과 저장 (콘솔 서버)
      delegate_to: localhost
      run_once: true
      vars:
        ansible_python_interpreter: "{{{{ ansible_playbook_python }}}}"
      ansible.builtin.copy:
        dest: "{{{{ console_artifact_dir | default('/tmp') }}}}/cve_scan.json"
        mode: "0644"
        content: >-
          {{"products": {{{{ cve_products | to_json }}}}, "hosts": {{
          {{%- for h in ansible_play_hosts_all -%}}
          {{%- set o = hostvars[h].cve_out | default({{}}) -%}}
          {{{{ h | to_json }}}}: {{"ok": {{{{ ((o.rc | default(-1)) == 0 and not (o.unreachable | default(false))) | to_json }}}},
          "lines": {{{{ (o.stdout_lines | default([])) | select('match', '^[PD]\\\\|') | list | to_json }}}},
          "msg": {{{{ (o.msg | default('')) | string | truncate(300) | to_json }}}}}}{{{{ '' if loop.last else ',' }}}}
          {{%- endfor -%}}
          }}}}
'''
