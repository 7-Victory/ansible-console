"""버전 비교와 판정(영향 있음/추가 확인 필요/영향 없음), 저장된 CVE 전체 재판정"""
from __future__ import annotations

import re


from ..config import INV_DIR
from .catalog import OS_FAMILY, PRODUCT_GROUP, PRODUCT_LABEL
from .custom import product_key, uncategorized_keys
from .store import cve_row, judged_inventories
from ..db import db, now_iso
from ..inventory import read_inventory


def vkey(v: str) -> list:
    out = []
    for t in re.findall(r"\d+|[a-z]+", v.lower()):
        out.append((1, int(t)) if t.isdigit() else (0, t))   # 1.0rc1 < 1.0
    return out


def vcmp(a: str, b: str) -> int:
    ka, kb = vkey(a), vkey(b)
    n = max(len(ka), len(kb))
    ka += [(1, 0)] * (n - len(ka))
    kb += [(1, 0)] * (n - len(kb))
    return (ka > kb) - (ka < kb)


def in_range(m: dict, v: str) -> bool | None:
    """True: 영향 범위 안, False: 밖, None: NVD가 범위를 정하지 않음(모든 버전)"""
    bounds = [m.get(k) for k in ("si", "se", "ei", "ee")]
    if any(bounds):
        if m.get("si") and vcmp(v, m["si"]) < 0:
            return False
        if m.get("se") and vcmp(v, m["se"]) <= 0:
            return False
        if m.get("ei") and vcmp(v, m["ei"]) > 0:
            return False
        if m.get("ee") and vcmp(v, m["ee"]) >= 0:
            return False
        return True
    if m.get("version") not in (None, "", "*", "-"):
        return vcmp(v, m["version"]) == 0
    return None


def range_text(m: dict) -> str:
    parts = []
    if m.get("si"):
        parts.append(f"{m['si']} 이상")
    if m.get("se"):
        parts.append(f"{m['se']} 초과")
    if m.get("ei"):
        parts.append(f"{m['ei']} 이하")
    if m.get("ee"):
        parts.append(f"{m['ee']} 미만")
    if parts:
        return " ~ ".join(parts) if len(parts) == 2 else parts[0]
    if m.get("version") not in (None, "", "*", "-"):
        return m["version"]
    return "모든 버전"


def judge(cve: dict, product: str, a: dict) -> tuple[str, str]:
    """판정에 "재시작/재부팅 안 함" 상태를 반영"""
    verdict, reason = judge_version(cve, product, a)
    if a.get("running") != 2:
        return verdict, reason
    if product == "kernel":
        return verdict, (f"{reason} 참고로 이 서버에는 새 커널이 설치되어 있지만 재부팅하지 않아 "
                         f"지금은 {a['version']}로 실행 중입니다 ({a.get('detail') or ''}).")
    stale = ("실행 중인 프로세스가 설치 파일이 바뀌기 전에 시작되어(업데이트 후 재시작 안 함), "
             "메모리에서는 이전 버전이 실행 중일 수 있습니다.")
    if verdict == "clear":
        return "review", f"설치 파일 기준으로는 영향 범위 밖이지만, {stale} 서비스를 재시작한 뒤 다시 점검하세요."
    return verdict, f"{reason} 또한 {stale}"


def judge_version(cve: dict, product: str, a: dict) -> tuple[str, str]:
    """('affected' | 'review' | 'clear', 이유)
    product: 콘솔 제품(java 등) 또는 사용자 플레이북의 제품 키("vendor:product")"""
    label = PRODUCT_LABEL.get(product, product)
    if product in PRODUCT_LABEL:
        ms = [m for m in cve["matches"] if m["category"] == product]
    else:   # 사용자 플레이북: 기본 점검 플레이북이 없는 같은 CPE 제품의 영향 범위
        ms = [m for m in cve["matches"] if not m["category"] and product_key(m["vendor"], m["product"]) == product]
    v = (a["version"] or "").strip()
    pkg = a["source"] if str(a["source"]).startswith(("rpm:", "dpkg:")) else ""
    if product == "os":
        os_id = a["path"] or ""
        if not ms:
            return "review", "NVD가 아직 영향 제품을 분석하지 않았습니다. 설명을 보고 확인하세요."
        for m in ms:
            fam = OS_FAMILY.get((m["vendor"], m["product"]), set())
            mv = m["version"]
            if os_id in fam:
                same = mv in ("*", "-", "") or (
                    v.split(".")[:2] == mv.split(".")[:2] if os_id == "ubuntu" else v.split(".")[0] == mv.split(".")[0])
                if same:
                    return "review", (f"운영체제 {a['detail'] or os_id + ' ' + v}이(가) 영향 목록에 있습니다. "
                                      "어떤 패키지가 해당하는지 배포판 보안 공지(RHSA, USN, DSA 등)에서 확인하세요.")
        return "clear", f"운영체제 {a['detail'] or os_id + ' ' + v}은(는) 영향 목록에 없습니다."
    if product == "windows":
        return judge_windows(ms, a)
    if not ms:
        return "review", f"NVD가 아직 영향 버전을 분석하지 않았고, 설명에 {label}이(가) 언급되어 있습니다."
    if not v:
        return "review", "서버에서 설치 버전을 확인하지 못했습니다."
    if product == "java" and "_" in v:
        return "review", f"Java 8 형식 버전({v})은 자동 비교가 정확하지 않습니다."
    up = v
    if product == "kernel":
        mt = re.match(r"\d+(?:\.\d+)*", v)
        up = mt.group(0) if mt else v
    res = [(in_range(m, up), m) for m in ms]
    hit = next((m for r, m in res if r), None)
    if hit:
        rng = range_text(hit)
        if product == "kernel" and "-" in v:
            return "review", (f"커널 {v}의 기준 버전 {up}이(가) 영향 범위({rng})에 들어가지만, 배포판 커널은 보안 패치를 "
                              "버전 번호를 바꾸지 않고 적용(백포트)하는 경우가 많습니다. 배포판 보안 공지로 확인하세요.")
        if pkg:
            return "review", (f"설치 버전 {v}이(가) 영향 범위({rng})에 들어가지만, 배포판 패키지({pkg})는 보안 패치를 "
                              "버전 번호를 바꾸지 않고 적용(백포트)하는 경우가 많습니다. 배포판 보안 공지로 확인하세요.")
        return "affected", f"설치 버전 {v}이(가) 영향 범위({rng})에 들어갑니다."
    if any(r is None for r, _ in res):
        return "review", "NVD가 버전 범위를 정하지 않고 모든 버전을 영향 대상으로 표시했습니다."
    ranges = ", ".join(sorted({range_text(m) for m in ms}))[:200]
    return "clear", f"설치 버전 {v}은(는) 영향 범위({ranges}) 밖입니다."


def judge_windows(ms: list[dict], a: dict) -> tuple[str, str]:
    """Windows: 서버의 Windows 종류(CPE 제품 이름)가 같은 항목만 보고, 빌드 번호(10.0.17763.6054)를 영향 범위와 비교.
    Windows는 누적 업데이트를 설치하면 빌드 번호(마지막 자리)가 올라가므로 빌드 번호로 패치 여부를 알 수 있음"""
    v = (a["version"] or "").strip()
    name = a["detail"] or "Windows"
    prod, _, qual = (a["path"] or "").partition(":")   # 예: windows_server_2012:r2
    if not prod:
        return "review", f"{name} ({v})의 종류를 알아내지 못해 자동으로 비교하지 못했습니다. 영향 제품 목록을 보고 확인하세요."
    ranged = [m for m in ms if m["product"] == prod and any(m.get(k) for k in ("si", "se", "ei", "ee"))]
    # 범위(수정 빌드) 없이 이 Windows 전체가 영향 대상. 버전 칸은 R2 같은 판 구분 (windows_server_2012:r2)
    open_ = any(m["product"] == prod and not any(m.get(k) for k in ("si", "se", "ei", "ee")) and
                (m.get("version") in (None, "", "*", "-") or m["version"].lower() == qual.lower()) for m in ms)
    if not ranged and not open_:
        return "clear", f"{name}은(는) 영향 목록에 없습니다."
    hit = next((m for m in ranged if in_range(m, v)), None)
    if hit:
        return "affected", (f"{name}의 빌드 {v}이(가) 영향 범위({range_text(hit)})에 들어갑니다. "
                            "이 취약점을 고친 누적 업데이트(KB)를 설치하세요.")
    if open_:
        return "review", (f"{name}이(가) 영향 목록에 있지만 NVD에 수정된 빌드 번호가 없어 자동으로 비교하지 못했습니다. "
                          "Microsoft 보안 업데이트 안내에서 이 취약점의 KB가 설치되었는지 확인하세요.")
    ranges = ", ".join(sorted({range_text(m) for m in ranged}))[:200]
    return "clear", f"{name}의 빌드 {v}은(는) 영향 범위({ranges}) 밖입니다 (업데이트 설치됨)."


def evaluate_cves(only: set[str] | None = None) -> None:
    """저장된 CVE를 현재 자산 정보로 다시 판정. only: 이 제품들에 관련된 CVE만"""
    targets = judged_inventories()   # 자동 점검 대상 + "점검하기"로 직접 점검한 인벤토리
    inv_hosts = {i: {h["name"] for g in read_inventory(INV_DIR / i)["groups"] for h in g["hosts"]} for i in targets}
    with db() as conn:
        assets = [dict(r) for r in conn.execute(
            f"SELECT * FROM cve_assets WHERE inventory IN ({','.join('?' * len(targets))})", targets)] if targets else []
        scans = {(r[0], r[1]) for r in conn.execute("SELECT inventory, grp FROM cve_scans")}
        failed = [dict(r) for r in conn.execute("SELECT * FROM cve_host_status WHERE ok=0")]
        rows = [cve_row(r) for r in conn.execute("SELECT * FROM cves")]
    by_product: dict[str, list] = {}
    for a in assets:
        if a["host"] in inv_hosts.get(a["inventory"], ()):
            by_product.setdefault(a["product"], []).append(a)
    now = now_iso()
    updates, results = [], []
    for c in rows:
        cats = set(c["categories"])
        ckeys = uncategorized_keys(c["matches"])   # 사용자 플레이북으로 점검하는 제품 키
        if only is not None and not ((cats | ckeys) & only):
            continue
        res = []
        if cats or ckeys:
            for p in sorted(cats) + sorted(ckeys):
                for a in by_product.get(p, []):
                    verdict, reason = judge(c, p, a)
                    res.append((c["id"], a["inventory"], a["host"], p, a["version"], a["source"], verdict, reason))
            seen = set()
            for f in failed:
                g = f["grp"]
                if f["inventory"] in inv_hosts and f["host"] in inv_hosts[f["inventory"]] and \
                        (any(PRODUCT_GROUP[p] == g for p in cats) or g in ckeys) and (f["inventory"], f["host"]) not in seen:
                    seen.add((f["inventory"], f["host"]))
                    res.append((c["id"], f["inventory"], f["host"], g if g in ckeys else next(p for p in cats if PRODUCT_GROUP[p] == g),
                                "", "", "review", f"서버에 접속하지 못해 확인하지 못했습니다. {f['message'] or ''}".strip()))
        groups = {PRODUCT_GROUP[p] for p in cats}
        custom_scanned = any((i, k) in scans for i in targets for k in ckeys)
        scanned = custom_scanned or any((i, g) in scans for i in targets for g in groups)
        if not cats and not custom_scanned:
            status = "unsupported"   # 기본 점검 플레이북이 없고, 사용자 플레이북으로 점검한 적도 없음
        elif not targets or not scanned:
            status = "pending"
        elif any(r[6] == "affected" for r in res):
            status = "affected"
        elif any(r[6] == "review" for r in res):
            status = "review"
        else:
            status = "clear"
        aff = len({(r[1], r[2]) for r in res if r[6] == "affected"})
        rev = len({(r[1], r[2]) for r in res if r[6] == "review"})
        updates.append((status, aff, rev, now, c["id"]))
        results.append((c["id"], res))
    with db() as conn:
        for cid, res in results:
            conn.execute("DELETE FROM cve_results WHERE cve_id=?", (cid,))
            conn.executemany("INSERT INTO cve_results VALUES (?,?,?,?,?,?,?,?)", res)
        conn.executemany("UPDATE cves SET status=?, affected=?, review=?, evaluated_at=? WHERE id=?", updates)
