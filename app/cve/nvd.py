"""NVD CVE API 2.0 호출(API 키 파일, 요청 간격, 재시도)과 응답 해석, 저장"""
from __future__ import annotations

import json
import os
import re
import time
from datetime import datetime, timedelta
from pathlib import Path


from .catalog import cpe_category
from ..db import db, now_iso


# 흐름: (1) 매일 새벽 NVD에서 치명(CRITICAL) 등급 CVE를 가져옴
#       (2) CVE의 영향 제품(CPE)을 콘솔이 점검하는 제품(리눅스, Java, PHP ...)에 연결
#       (3) 해당 제품 점검 플레이북을 대상 인벤토리에 실행해 설치 버전을 모음
#       (4) 설치 버전과 영향 버전 범위를 비교해 서버마다 판정
NVD_URL = os.environ.get("ACONSOLE_NVD_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")


NVD_DELAY = float(os.environ.get("ACONSOLE_NVD_DELAY", "0") or 0)   # 테스트용. 0이면 NVD 권장값 사용


CVE_WINDOW = timedelta(hours=24)   # 수집할 때마다 최소 최근 24시간 동안 최종 수정된 CVE를 조회
CVE_OVERLAP = timedelta(minutes=10)   # 지난 수집과 겹쳐 조회할 시간 (NVD 반영 지연 대비)
NVD_MAX_RANGE = timedelta(days=119)   # NVD가 한 번에 허용하는 최대 기간(120일)보다 조금 짧게


def fetch_window(end: datetime, last_end: str | None) -> datetime:
    """조회 시작 시각. 평소에는 24시간 전이고, 지난 수집 이후 하루 넘게 비었으면(서버가 꺼져 있었거나
    수집이 실패한 경우) 마지막으로 성공한 수집 시각까지 넓혀 빈틈이 없게 함. 지난 수집과는 10분 겹침"""
    start = end - CVE_WINDOW
    if last_end:
        try:
            start = min(start, datetime.fromisoformat(last_end) - CVE_OVERLAP)
        except ValueError:
            pass
    return start


NVD_KEY_FILE = Path(os.environ.get("ACONSOLE_NVD_KEY_FILE", "/home/ubuntu/ansible_console/nvdkey"))


def nvd_api_key() -> tuple[str | None, str]:
    """(키, 상태 설명). 키 파일은 수집할 때마다 다시 읽으므로 바꾸면 다음 수집부터 적용됨"""
    try:
        key = NVD_KEY_FILE.read_text(encoding="utf-8").strip().splitlines()[0].strip()
    except FileNotFoundError:
        return None, "키 파일이 없습니다"
    except (OSError, IndexError, UnicodeDecodeError) as e:
        return None, f"키 파일을 읽지 못했습니다 ({type(e).__name__})"
    if not re.fullmatch(r"[A-Za-z0-9-]{20,80}", key):
        return None, "키 파일 내용이 NVD API 키 형식이 아닙니다"
    return key, "사용 중"


def parse_cpe(criteria: str) -> dict:
    p = criteria.split(":")
    p += [""] * (7 - len(p))
    return {"part": p[2], "vendor": p[3], "product": p[4], "version": p[5], "update": p[6]}


CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def parse_nvd(item: dict, critical_only: bool = True) -> tuple[dict | None, str]:
    """NVD 응답의 CVE 하나를 내부 형식으로. 쓰지 않을 CVE면 (None, 이유)

    - 거부(Rejected)된 CVE, 영향 제품(CPE) 분석 전인 CVE, 하드웨어만 해당하는 CVE는 제외
    - critical_only: 매일 수집은 치명(CRITICAL)만. ID를 지정해 불러올 때는 등급과 상관없이 받음
    """
    c = item.get("cve", item)
    if str(c.get("vulnStatus", "")).lower() in ("rejected", "reject"):
        return None, "거부(Rejected)된 CVE입니다."
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    metrics = c.get("metrics", {})
    found = []   # (치명 여부, 점수, CVSS 버전, 벡터, 등급), NVD가 매긴 Primary 점수를 먼저
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        for m in sorted(metrics.get(key, []), key=lambda m: m.get("type") != "Primary"):
            d = m.get("cvssData", {})
            sev = str(d.get("baseSeverity") or m.get("baseSeverity") or "").upper()
            found.append((sev == "CRITICAL", d.get("baseScore"), ver, d.get("vectorString", ""), sev))
    best = next((f for f in found if f[0]), None)   # 치명 점수가 하나라도 있으면 그것
    if not best:
        if critical_only or not found:
            return None, "치명(CRITICAL) 등급이 아닙니다." if found else "아직 CVSS 점수가 없습니다."
        best = found[0]
    matches, seen = [], set()
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                if not cm.get("vulnerable"):
                    continue
                cpe = parse_cpe(cm.get("criteria", ""))
                key = (cm.get("criteria"), cm.get("versionStartIncluding"), cm.get("versionStartExcluding"),
                       cm.get("versionEndIncluding"), cm.get("versionEndExcluding"))
                if key in seen:   # 같은 제품/범위가 여러 구성에 반복되면 한 번만
                    continue
                seen.add(key)
                matches.append({
                    **cpe, "criteria": cm.get("criteria", ""),
                    "si": cm.get("versionStartIncluding"), "se": cm.get("versionStartExcluding"),
                    "ei": cm.get("versionEndIncluding"), "ee": cm.get("versionEndExcluding"),
                    "category": cpe_category(cpe["vendor"], cpe["product"]),
                })
    if not matches:
        return None, f"NVD가 아직 영향 제품(CPE)을 분석하지 않았습니다 (NVD 상태: {c.get('vulnStatus', '-')})."
    if all(m["part"] == "h" for m in matches):
        return None, "영향 제품이 하드웨어뿐이라 서버 점검 대상이 아닙니다."
    cats = sorted({m["category"] for m in matches if m["category"]})
    products = sorted({f"{m['vendor']} {m['product']}" for m in matches})
    refs = [{"url": r.get("url"), "tags": r.get("tags", [])} for r in c.get("references", [])][:40]
    return {
        "id": c["id"], "published": c.get("published"), "last_modified": c.get("lastModified"),
        "vuln_status": c.get("vulnStatus", ""), "score": best[1], "cvss_version": best[2], "vector": best[3],
        "severity": best[4] or "-", "description": desc, "matches": matches, "products": products,
        "categories": cats, "keyword_only": 0, "refs": refs,
    }, ""


def nvd_request(params: dict, api_key: str | None) -> dict:
    import urllib.error
    import urllib.parse
    import urllib.request
    flags = [k for k, v in params.items() if v == ""]   # noRejected처럼 값 없이 보내는 인자
    url = NVD_URL + "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v != ""}) + "".join("&" + f for f in flags)
    headers = {"User-Agent": "AnsibleConsole/1.0"}
    if api_key:
        headers["apiKey"] = api_key
    last = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=90) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            last = f"NVD 응답 오류 {e.code}" + (" (요청 한도 초과 또는 잘못된 API 키)" if e.code == 403 else "")
            if e.code not in (403, 429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = f"NVD에 연결하지 못했습니다: {getattr(e, 'reason', e)}"
        time.sleep(NVD_DELAY or 30)
    raise RuntimeError(last or "NVD 요청 실패")


def nvd_fetch(start: datetime, end: datetime, api_key: str | None) -> list[dict]:
    """start~end에 최종 수정(lastModified)된 CVE 중 CVSS v3 또는 v4 치명(CRITICAL) 등급. 거부된 CVE는 제외"""
    delay = NVD_DELAY or (1.0 if api_key else 6.0)
    fmt = "%Y-%m-%dT%H:%M:%S.000+00:00"
    found: dict[str, dict] = {}
    first = True
    s = start
    while s < end:   # 120일보다 길면 나눠서 조회
        e = min(end, s + NVD_MAX_RANGE)
        for sev_param in ("cvssV3Severity", "cvssV4Severity"):
            idx = 0
            while True:
                if not first:
                    time.sleep(delay)
                first = False
                data = nvd_request({"lastModStartDate": s.strftime(fmt), "lastModEndDate": e.strftime(fmt),
                                    sev_param: "CRITICAL", "noRejected": "", "resultsPerPage": 2000,
                                    "startIndex": idx}, api_key)
                for item in data.get("vulnerabilities", []):
                    rec, _ = parse_nvd(item)   # 거부, 치명 아님, CPE 분석 전인 것은 여기서 거름
                    if rec:
                        found[rec["id"]] = rec
                idx += int(data.get("resultsPerPage") or 0)
                if not data.get("resultsPerPage") or idx >= int(data.get("totalResults") or 0):
                    break
        s = e
    return list(found.values())


def nvd_fetch_ids(ids: list[str], api_key: str | None) -> list[tuple[str, dict | None, str]]:
    """지정한 CVE를 하나씩 가져옴. [(ID, 결과 또는 None, 못 쓰는 이유)]"""
    delay = NVD_DELAY or (1.0 if api_key else 6.0)
    out = []
    for i, cid in enumerate(ids):
        if i:
            time.sleep(delay)
        try:
            data = nvd_request({"cveId": cid}, api_key)
        except RuntimeError as e:
            out.append((cid, None, str(e)))
            continue
        items = data.get("vulnerabilities", [])
        if not items:
            out.append((cid, None, "NVD에 없는 CVE입니다. ID를 확인하세요."))
            continue
        rec, reason = parse_nvd(items[0], critical_only=False)
        out.append((cid, rec, reason))
    return out


def ignored_ids() -> set[str]:
    with db() as conn:
        return {r[0] for r in conn.execute("SELECT id FROM cve_ignored")}


def store_cves(records: list[dict], force: bool = False) -> list[str]:
    """저장하고, 새로 생겼거나 NVD 수정 시각이 바뀐 CVE ID를 돌려줌.
    사용자가 삭제한 CVE는 매일 수집에서 다시 넣지 않음. force=True면 수정 시각이 같아도 다시 저장"""
    changed = []
    now = now_iso()
    skip = ignored_ids()
    with db() as conn:
        for r in records:
            if r["id"] in skip:
                continue
            old = conn.execute("SELECT last_modified FROM cves WHERE id=?", (r["id"],)).fetchone()
            if old and old[0] == r["last_modified"] and not force:
                continue
            changed.append(r["id"])
            conn.execute(
                "INSERT OR REPLACE INTO cves (id, published, last_modified, vuln_status, score, cvss_version, vector, "
                "severity, description, matches, products, categories, keyword_only, refs, status, fetched_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',?)",
                (r["id"], r["published"], r["last_modified"], r["vuln_status"], r["score"], r["cvss_version"],
                 r["vector"], r["severity"], r["description"], json.dumps(r["matches"]), json.dumps(r["products"]),
                 json.dumps(r["categories"]), r["keyword_only"], json.dumps(r["refs"]), now))
    return changed
