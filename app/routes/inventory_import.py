"""엑셀/CSV로 인벤토리 가져오기 API와 양식 내려받기"""
from __future__ import annotations

import csv
import io
import re
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from ..config import ADDR_RE, GROUP_RE, HOST_RE, KEY_DIR
from ..variables import KEY_VARS, check_var


router = APIRouter()


HEADER_ALIASES = {
    "group": {"그룹", "그룹명", "group", "groups"},
    "name": {"서버", "서버 이름", "서버이름", "서버명", "호스트", "호스트명", "host", "hostname", "name", "inventory_hostname"},
    "ansible_host": {"ansible_host", "주소", "ip", "ip 주소", "ip주소", "address", "접속 주소"},
}


def cell_str(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v).strip()


def read_table(filename: str, data: bytes) -> list[list[str]]:
    if filename.lower().endswith(".csv"):
        for enc in ("utf-8-sig", "cp949"):
            try:
                text = data.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        else:
            raise HTTPException(400, "CSV 파일의 글자 인코딩을 읽을 수 없습니다. UTF-8로 저장하세요.")
        return [[cell_str(c) for c in row] for row in csv.reader(io.StringIO(text))]
    from openpyxl import load_workbook
    try:
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception:
        raise HTTPException(400, "엑셀 파일을 열 수 없습니다. .xlsx 형식인지 확인하세요 (.xls는 .xlsx로 다시 저장하세요).")
    ws = wb.worksheets[0]
    return [[cell_str(c) for c in row] for row in ws.iter_rows(values_only=True)]


@router.post("/api/inventories/import/parse")
async def import_parse(request: Request, filename: str = "inventory.xlsx"):
    data = await request.body()
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(400, "파일이 너무 큽니다 (최대 5MB).")
    rows = [r for r in read_table(filename, data) if any(r)]
    if not rows:
        raise HTTPException(400, "빈 파일입니다.")
    header = [h.strip() for h in rows[0]]
    cols: dict[str, int] = {}
    var_cols: list[tuple[int, str]] = []
    for i, h in enumerate(header):
        low = h.lower()
        role = next((r for r, names in HEADER_ALIASES.items() if low in names), None)
        if role and role not in cols:
            cols[role] = i
        elif h:
            var_cols.append((i, h))
    if "name" not in cols:
        raise HTTPException(400, "첫 줄에 '서버 이름' 열이 없습니다. 양식을 내려받아 첫 줄(제목 줄)을 맞춰 주세요.")
    keys_by_name = {k.name: str(k) for k in KEY_DIR.iterdir() if k.is_file()}
    groups: dict[str, dict] = {}
    errors, var_count, host_names = [], 0, set()
    for n, row in enumerate(rows[1:5001], start=2):
        get = lambda i: row[i] if i < len(row) else ""
        name, addr = get(cols["name"]), get(cols["ansible_host"]) if "ansible_host" in cols else ""
        if not name:
            if any(row):
                errors.append({"row": n, "message": "서버 이름이 비어 있습니다."})
            continue
        if not HOST_RE.match(name):
            errors.append({"row": n, "message": f"서버 이름 '{name}'은(는) 쓸 수 없습니다."})
            continue
        if addr and not ADDR_RE.match(addr):
            errors.append({"row": n, "message": f"{name}의 ansible_host '{addr}'에 공백이나 따옴표를 쓸 수 없습니다."})
        hvars = {}
        for i, key in var_cols:
            v = get(i)
            if not v:
                continue
            if key in KEY_VARS and v in keys_by_name:   # 올린 키 이름을 쓰면 경로로 바꿈
                v = keys_by_name[v]
            if msg := check_var(key, v, "host"):
                errors.append({"row": n, "message": f"{name}의 변수 {key}: {msg}"})
            hvars[key] = v
            var_count += 1
        gnames = [g.strip() for g in re.split(r"[,;]", get(cols["group"]) if "group" in cols else "") if g.strip()] or ["servers"]
        for g in gnames:
            if not GROUP_RE.match(g) or g == "all":
                errors.append({"row": n, "message": f"그룹 이름 '{g}'은(는) 쓸 수 없습니다. 영문, 숫자, 밑줄만 쓰세요."})
                continue
            grp = groups.setdefault(g, {"name": g, "hosts": [], "children": []})
            grp["hosts"].append({"name": name, "ansible_host": addr, "vars": hvars, "extra": []})
        host_names.add(name)
    if len(rows) > 5001:
        errors.append({"row": 5002, "message": "한 번에 5000줄까지만 가져올 수 있습니다."})
    return {"groups": list(groups.values()), "hosts": len(host_names), "vars": var_count,
            "var_columns": [h for _, h in var_cols], "errors": errors[:200], "error_count": len(errors)}


@router.get("/api/inventories/import/template.xlsx")
def import_template():
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    wb = Workbook()
    ws = wb.active
    ws.title = "인벤토리"
    ws.append(["그룹", "서버 이름", "ansible_host", "ansible_user", "ansible_port", "ansible_ssh_private_key_file"])
    for c in ws[1]:
        c.font = Font(bold=True)
        c.fill = PatternFill("solid", fgColor="E7EEE4")
    ws.append(["web", "web1", "10.0.1.11", "deploy", 22, ""])
    ws.append(["web", "web2", "10.0.1.12", "deploy", 22, ""])
    ws.append(["db", "db1", "10.0.2.11", "dbadmin", 2222, ""])
    for col, w in zip("ABCDEF", (14, 18, 16, 14, 13, 30)):
        ws.column_dimensions[col].width = w
    help_ws = wb.create_sheet("설명")
    for line in [
        ["열", "설명"],
        ["그룹", "서버가 속할 그룹. 여러 그룹은 쉼표로 구분 (예: web, prod). 비우면 servers 그룹"],
        ["서버 이름", "필수. Ansible에서 부를 이름 (영문, 숫자, 점, 밑줄, 하이픈)"],
        ["ansible_host", "접속할 IP 또는 도메인"],
        ["그 밖의 열", "열 제목이 변수 이름이 됩니다 (예: ansible_user, ansible_port). 칸을 비우면 그 서버에는 넣지 않습니다"],
        ["ansible_ssh_private_key_file", "SSH 키 메뉴에 올린 키 이름을 적으면 그 키를 씁니다"],
        ["주의", "비밀번호 같은 값은 넣지 마세요. 인벤토리의 변수 설정(vault 암호화)에서 관리합니다"],
    ]:
        help_ws.append(line)
    help_ws["A1"].font = help_ws["B1"].font = Font(bold=True)
    help_ws.column_dimensions["A"].width = 30
    help_ws.column_dimensions["B"].width = 90
    buf = io.BytesIO()
    wb.save(buf)
    return Response(buf.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": "attachment; filename*=UTF-8''inventory-template.xlsx"})
