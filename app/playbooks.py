"""플레이북 파일 경로 확인, 예제 플레이북, 문법 오류 여부, 태그 찾기"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from fastapi import HTTPException

from .config import CVE_PB_DIR, NAME_RE, PB_DIR, PB_EXTS, PB_NAME_RE
from .utils import _AnsibleYamlLoader, file_info


def resolve_playbook(name: str, must_exist: bool = True) -> Path:
    """플레이북 이름 -> 경로. 이름은 "파일.yml" 또는 CVE 폴더의 "cve/파일.yml" """
    if not PB_NAME_RE.match(name):
        raise HTTPException(400, "파일 이름은 영문, 숫자, '.', '_', '-'만 쓸 수 있고 영문이나 숫자로 시작해야 합니다. "
                                 "폴더는 cve/만 쓸 수 있습니다.")
    if Path(name).suffix.lower() not in PB_EXTS:
        raise HTTPException(400, "플레이북은 .yml 또는 .yaml 파일이어야 합니다.")
    path = (PB_DIR / name).resolve()
    if path.parent not in (PB_DIR, CVE_PB_DIR.resolve()):
        raise HTTPException(400, "잘못된 경로입니다.")
    if must_exist and not path.is_file():
        raise HTTPException(404, "플레이북을 찾을 수 없습니다.")
    return path


def playbook_name(path: Path) -> str:
    """경로 -> 콘솔에서 쓰는 플레이북 이름 (CVE 폴더면 "cve/파일.yml")"""
    return path.relative_to(PB_DIR).as_posix()


def playbook_files() -> list[Path]:
    """플레이북 폴더와 CVE 폴더의 플레이북. 일반 플레이북 먼저, 그다음 CVE 폴더 (각각 이름순)"""
    out: list[Path] = []
    for d in (PB_DIR, CVE_PB_DIR):
        if d.is_dir():
            out += [p for p in sorted(d.iterdir(), key=lambda p: p.name.lower())
                    if p.is_file() and NAME_RE.match(p.name) and p.suffix.lower() in PB_EXTS]
    return out


def playbook_info(path: Path) -> dict:
    return {**file_info(path), "name": playbook_name(path)}


EXCEL_EXAMPLE = """---
# 서버 목록을 엑셀로 만드는 예제입니다.
# 콘솔은 실행마다 결과 파일 폴더를 만들어 console_artifact_dir 변수로 넘겨 줍니다.
# 이 폴더에 저장한 파일은 실행 결과 화면과 실행 기록에서 내려받을 수 있습니다.
- name: 서버 목록 엑셀 보고서
  hosts: all
  gather_facts: false
  tasks:
    - name: 서버 정보 모으기
      ansible.builtin.set_fact:
        report_row: "{{ [inventory_hostname, ansible_host | default(''), group_names | join(', ')] }}"

    - name: 엑셀 파일 만들기 (콘솔 서버에서 Python 실행)
      delegate_to: localhost
      run_once: true
      ansible.builtin.command:
        argv:
          - "{{ ansible_playbook_python }}"
          - "-c"
          - |
            import json, sys
            from openpyxl import Workbook
            from openpyxl.styles import Font, PatternFill
            rows = json.loads(sys.argv[1])
            wb = Workbook()
            ws = wb.active
            ws.title = "서버 목록"
            ws.append(["서버", "주소", "그룹"])
            for c in ws[1]:
                c.font = Font(bold=True)
                c.fill = PatternFill("solid", fgColor="E7EEE4")
            for r in rows:
                ws.append(r)
            for col, width in zip("ABC", (24, 18, 30)):
                ws.column_dimensions[col].width = width
            wb.save(sys.argv[2])
          - "{{ ansible_play_hosts_all | map('extract', hostvars, 'report_row') | list | to_json }}"
          - "{{ console_artifact_dir | default('/tmp') }}/server-list.xlsx"
"""


def playbook_has_error(path: Path) -> bool:
    try:
        list(yaml.load_all(path.read_text(encoding="utf-8", errors="replace"), Loader=_AnsibleYamlLoader))
        return False
    except yaml.YAMLError:
        return True


def collect_tags(node: Any, found: set[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "tags":
                vals = v if isinstance(v, list) else str(v).split(",") if v is not None else []
                for t in vals:
                    t = str(t).strip()
                    if t and t not in ("always", "never", "all", "tagged", "untagged") and "{{" not in t:
                        found.add(t)
            else:
                collect_tags(v, found)
    elif isinstance(node, list):
        for v in node:
            collect_tags(v, found)


def seed_playbook_examples() -> None:
    """처음 설치했을 때 예제 플레이북 (ping, 엑셀 보고서)"""
    if not any(p.is_file() and p.suffix.lower() in PB_EXTS for p in PB_DIR.iterdir()):
        (PB_DIR / "excel-report.yml").write_text(EXCEL_EXAMPLE, encoding="utf-8")
        (PB_DIR / "ping.yml").write_text(
            "---\n"
            "- name: 연결 확인\n"
            "  hosts: all\n"
            "  gather_facts: false\n"
            "  tasks:\n"
            "    - name: ping\n"
            "      ansible.builtin.ping:\n"
            "\n"
            "    - name: 호스트 이름 출력\n"
            "      ansible.builtin.debug:\n"
            "        msg: \"{{ inventory_hostname }} 응답 확인\"\n",
            encoding="utf-8",
        )
