"""CVE 취약점 API: 설정, 최근 24시간 가져오기, 자산 점검, 목록/상세, 점검하기, 서버 자산, CVE별 플레이북 유무"""
from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..config import ACTIVE, ARTIFACT_DIR, INV_DIR, SERVER_VAULT
from ..cve.catalog import GROUP_FILE, GROUP_LABEL, PRODUCT_GROUP, PRODUCT_LABEL, SCAN_ALL_FILE
from ..cve.matching import evaluate_cves
from ..cve.nvd import CVE_ID_RE, NVD_KEY_FILE, nvd_api_key
from ..cve.service import CVE_BUSY, cve_import_ids, cve_next_fetch, delete_cves, launch_cve_runs, start_pipeline
from ..cve.store import all_inventories, cve_row, cve_targets, judged_inventories
from ..db import db, iso_utc, kv_get, kv_set
from ..inventory import has_encrypted_vars, inv_dir, load_group_vars, read_inventory
from ..cve.custom import custom_for, custom_playbook_index, judge_playbooks, uncategorized_keys
from ..scheduler import get_tz, parse_hhmm
from ..security import secret_set


router = APIRouter()


class CveSettingsIn(BaseModel):
    inventories: list[str] = Field(default_factory=list, max_length=100)
    auto: bool = True
    time: str = "03:00"
    tz: str = Field("Asia/Seoul", max_length=64)
    vault_passwords: dict[str, str] = Field(default_factory=dict)  # 인벤토리별, 값이 ""면 지움


def cve_settings_view() -> dict:
    invs = kv_get("cve.inventories", [])
    return {
        "inventories": invs, "auto": kv_get("cve.auto", True), "time": kv_get("cve.time", "03:00"),
        "tz": kv_get("cve.tz", "Asia/Seoul"), "key_file": str(NVD_KEY_FILE), "key_status": nvd_api_key()[1],
        "vault_saved": [i for i in invs if kv_get(f"cve.vault.{i}")],
        "vault_needed": [i for i in invs if (INV_DIR / i / "hosts.ini").is_file()
                         and has_encrypted_vars(INV_DIR / i) and not SERVER_VAULT],
        "missing": [i for i in invs if not (INV_DIR / i / "hosts.ini").is_file()],
        # "점검하기"는 모든 인벤토리에서 고를 수 있으므로 전체 인벤토리 기준 vault 정보도 줌
        "vault_needed_all": [i for i in all_inventories() if has_encrypted_vars(INV_DIR / i) and not SERVER_VAULT],
        "vault_saved_all": [i for i in all_inventories() if kv_get(f"cve.vault.{i}")],
        "next": kv_get("cve.next"), "last_end": kv_get("cve.last_end"), "state": kv_get("cve.state", {}),
        "busy": "fetch" in CVE_BUSY, "groups": GROUP_LABEL, "products": PRODUCT_LABEL,
    }


@router.get("/api/cve/settings")
def get_cve_settings():
    return cve_settings_view()


@router.put("/api/cve/settings")
def put_cve_settings(body: CveSettingsIn):
    for i in body.inventories:
        inv_dir(i)
    parse_hhmm(body.time)
    get_tz(body.tz)
    for inv, pw in body.vault_passwords.items():
        if inv not in body.inventories:
            continue
        if pw:
            load_group_vars(inv_dir(inv), pw)   # 틀리면 403
            secret_set(f"cve.vault.{inv}", pw)
        elif pw == "":
            kv_set(f"cve.vault.{inv}", None)
    for old in kv_get("cve.inventories", []):
        if old not in body.inventories:
            kv_set(f"cve.vault.{old}", None)
    kv_set("cve.inventories", list(dict.fromkeys(body.inventories)))
    kv_set("cve.auto", body.auto)
    kv_set("cve.time", body.time)
    kv_set("cve.tz", body.tz)
    kv_set("cve.next", iso_utc(cve_next_fetch()))
    evaluate_cves()
    return cve_settings_view()


@router.post("/api/cve/fetch", status_code=202)
async def cve_fetch_now():
    """화면의 "최근 24시간 가져오기": 지금부터 24시간 전까지 NVD에 올라오거나 수정된 치명 등급 CVE"""
    if "fetch" in CVE_BUSY:
        raise HTTPException(409, "이미 수집 중입니다.")
    start_pipeline("manual", last_24h=True)
    await asyncio.sleep(0.05)
    return cve_settings_view()


@router.get("/api/cve/activity")
def cve_activity():
    """CVE 점검 진행 상황. 화면이 이 값이 0이 되는 순간 판정을 새로 읽음
    active: 대기/실행 중인 CVE 점검, pending: 끝났지만 결과(cve_scan.json)를 아직 반영하지 않은 점검 (최근 2분)"""
    recent = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
    with db() as conn:
        rows = conn.execute(
            "SELECT id, status, cve_processed, finished_at FROM runs WHERE (playbook LIKE 'cve/%' OR playbook LIKE 'cve-%') "
            "AND (status IN ('queued','running') OR (cve_processed=0 AND finished_at >= ?))", (recent,)).fetchall()
    active = sum(1 for r in rows if r["status"] in ACTIVE)
    pending = sum(1 for r in rows if r["status"] not in ACTIVE and (ARTIFACT_DIR / r["id"] / "cve_scan.json").is_file())
    return {"active": active, "pending": pending}


@router.post("/api/cve/scan")
async def cve_scan_all():
    if not cve_targets():
        raise HTTPException(400, "CVE 설정에서 점검할 인벤토리를 먼저 고르세요.")
    # 전체 제품 점검 + 자동 판정 형식으로 저장하는 사용자 플레이북(제품 줄이 있는 것) 모두
    index = custom_playbook_index()
    return await launch_cve_runs([SCAN_ALL_FILE, *sorted(index.judgeable & index.with_products)])


class CveIdsIn(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=500)


def clean_ids(raw: list[str], limit: int) -> list[str]:
    ids = []
    for part in raw:
        for t in re.split(r"[\s,;]+", part.strip().upper()):
            if not t:
                continue
            if not CVE_ID_RE.match(t):
                raise HTTPException(400, f"'{t}'은(는) CVE ID 형식이 아닙니다. 예: CVE-2024-3094")
            if t not in ids:
                ids.append(t)
    if not ids:
        raise HTTPException(400, "CVE ID를 입력하세요.")
    if len(ids) > limit:
        raise HTTPException(400, f"한 번에 {limit}개까지만 할 수 있습니다.")
    return ids


@router.post("/api/cves/import")
async def import_cves(body: CveIdsIn):
    ids = clean_ids(body.ids, 20)
    try:
        return await cve_import_ids(ids)
    except RuntimeError as e:
        raise HTTPException(409, str(e))


@router.post("/api/cves/delete")
def delete_cve_list(body: CveIdsIn):
    ids = clean_ids(body.ids, 500)
    return {"deleted": delete_cves(ids)}


@router.get("/api/cve/ignored")
def ignored_cves():
    with db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM cve_ignored ORDER BY deleted_at DESC LIMIT 500")]


@router.get("/api/cves")
def list_cves(status: str = "", q: str = "", limit: int = 500):
    sql, args = "SELECT id, published, last_modified, fetched_at, score, cvss_version, severity, products, categories, status, affected, " \
                "review, vuln_status, substr(description, 1, 220) AS description FROM cves WHERE 1=1", []
    if status:
        sql += " AND status=?"
        args.append(status)
    if q.strip():
        sql += " AND (id LIKE ? OR description LIKE ? OR products LIKE ?)"
        args += [f"%{q.strip()}%"] * 3
    # 가져온(새로 받거나 NVD 수정으로 다시 받은) 시각이 최근인 것부터. 같은 수집 안에서는 게시일 순
    sql += " ORDER BY fetched_at DESC, published DESC, id DESC LIMIT ?"
    args.append(max(1, min(limit, 2000)))
    index = custom_playbook_index()
    with db() as conn:
        rows = [dict(r) for r in conn.execute(sql, args)]
        counts = dict(conn.execute("SELECT status, COUNT(*) FROM cves GROUP BY status").fetchall())
        ignored = conn.execute("SELECT COUNT(*) FROM cve_ignored").fetchone()[0]
    for r in rows:
        r["products"] = json.loads(r["products"])
        r["categories"] = json.loads(r["categories"])
        # 플레이북 유무: 콘솔의 기본 점검 플레이북(제품 묶음) + 사용자가 작성한 플레이북
        r["playbooks"] = sorted({GROUP_FILE[PRODUCT_GROUP[p]] for p in r["categories"]})
        r["custom_playbooks"] = custom_for(r["id"], r["products"], index)[0]
    return {"items": rows, "counts": counts, "ignored": ignored, "settings": cve_settings_view()}


def custom_view(c: dict, index) -> dict:
    """상세 화면용: 연결된 사용자 플레이북 전체, CVE ID로만 연결된 것, 제품별, 자동 판정되는 것"""
    names, per_product = custom_for(c["id"], c["products"], index)
    # CVE ID로만 연결된 것: 제품 줄이 없는 예전 초안이나 직접 쓴 플레이북 (이 CVE의 모든 제품을 점검하는 것으로 봄)
    by_id = [n for n in index.by_id.get(c["id"], []) if n not in index.with_products]
    return {"custom_playbooks": names, "custom_by_id": by_id, "product_playbooks": per_product,
            "judgeable_playbooks": sorted(n for n in names if n in index.judgeable)}


@router.get("/api/cves/{cve_id}")
def get_cve(cve_id: str):
    with db() as conn:
        r = conn.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
        if not r:
            raise HTTPException(404, "CVE를 찾을 수 없습니다.")
        results = [dict(x) for x in conn.execute(
            "SELECT * FROM cve_results WHERE cve_id=? ORDER BY CASE verdict WHEN 'affected' THEN 0 WHEN 'review' THEN 1 "
            "ELSE 2 END, inventory, host", (cve_id,))]
        scans = [dict(x) for x in conn.execute("SELECT * FROM cve_scans")]
        status = [dict(x) for x in conn.execute("SELECT inventory, host, grp, ok FROM cve_host_status")]
    c = cve_row(r)
    c["matches"] = dedupe_matches(c["matches"])
    groups = sorted({PRODUCT_GROUP[p] for p in c["categories"]})
    targets = cve_targets()
    index = custom_playbook_index()
    # 점검 묶음: 콘솔 기본 점검 플레이북(제품 묶음) + 자동 판정 형식으로 저장하는 사용자 플레이북(제품 키)
    glist = [{"key": g, "label": GROUP_LABEL[g], "playbook": GROUP_FILE[g], "custom": False} for g in groups]
    glist += [{"key": k, "label": k, "playbook": n, "custom": True}
              for k, n in judge_playbooks(uncategorized_keys(c["matches"]), index)]
    keys = {g["key"] for g in glist}
    # 서버별 판정에 보여 줄 제품 (제품, 점검 묶음): 기본 제품 + 판정 형식의 작성 플레이북이 있는 CPE 제품
    prods = [(p, PRODUCT_GROUP[p]) for p in sorted(c["categories"])]
    prods += [(k, k) for k in sorted({g["key"] for g in glist if g["custom"]})]
    judged = judged_inventories()
    every = servers_by_inventory(all_inventories(), prods, results, scans, status)
    for v in every:
        v["target"] = v["inventory"] in targets
    c.update(results=results, groups=glist,
             scans=[s for s in scans if s["grp"] in keys and s["inventory"] in judged],
             targets=targets,
             inventories=[v for v in every if v["inventory"] in judged],   # 화면: 자동 점검 대상 + 직접 점검한 인벤토리
             all_inventories=every,                                         # "점검하기"에서 고를 수 있는 전체 인벤토리
             **custom_view(c, index))
    return c


def dedupe_matches(matches: list[dict]) -> list[dict]:
    """화면에 같은 줄(제품 + 영향 버전)이 두 번 나오지 않게 합침
    - NVD는 같은 제품/버전 범위를 여러 구성(configuration)에 반복해서 적기도 함
    - 업데이트만 다른 항목(예: simatic_braumat 8.2 update1~update5)은 한 줄로 합치고 업데이트 목록(updates)을 붙임"""
    by_key: dict[tuple, dict] = {}
    for m in matches:
        ver = m.get("version") or ""
        key = (m.get("part") or "", m.get("vendor") or "", m.get("product") or "", "" if ver in ("*", "-") else ver,
               *(m.get(k) or "" for k in ("si", "se", "ei", "ee")))
        upd = m.get("update") or ""
        if key not in by_key:
            by_key[key] = {**m, "updates": []}
        row = by_key[key]
        if upd not in ("", "*", "-") and upd not in row["updates"]:
            row["updates"].append(upd)
        if not row.get("category") and m.get("category"):
            row["category"] = m["category"]
    return list(by_key.values())


HOST_ORDER = {"affected": 0, "review": 1, "failed": 2, "clear": 3, "unscanned": 4, "unused": 5}


def servers_by_inventory(invs: list[str], prods: list[tuple[str, str]], results: list[dict], scans: list[dict],
                         status: list[dict]) -> list[dict]:
    """인벤토리마다 모든 서버의 사용 여부, 설치 버전, 판정
    prods: 이 CVE에서 점검하는 (제품, 점검 묶음). 묶음은 기본 제품이면 linux 등, 작성 플레이북이면 제품 키

    state: affected/review/clear(제품 사용, 판정 결과) · failed(접속/점검 실패) · unused(미사용) · unscanned(점검 전)
    제품을 하나라도 쓰는 서버는 이 CVE의 제품마다 한 줄씩 보여 줌 (설치 안 됨, 점검 전, 확인 못함 포함)
    """
    groups = {g for _, g in prods}
    out = []
    for inv in invs:
        try:
            hosts = list(dict.fromkeys(h["name"] for g in read_inventory(inv_dir(inv))["groups"] for h in g["hosts"]))
        except HTTPException:
            continue
        inv_scans = [s["scanned_at"] for s in scans if s["inventory"] == inv and s["grp"] in groups]
        st: dict[str, dict[str, int]] = {}   # 서버 -> {점검 묶음: ok}
        for s in status:
            if s["inventory"] == inv and s["grp"] in groups:
                st.setdefault(s["host"], {})[s["grp"]] = s["ok"]
        by_host: dict[str, list[dict]] = {}
        for r in results:
            if r["inventory"] == inv:
                by_host.setdefault(r["host"], []).append(
                    {k: r[k] for k in ("product", "version", "source", "verdict", "reason")})
        rows = []
        for h in hosts:
            items = by_host.get(h, [])
            used = [i for i in items if i["version"] or i["source"]]   # 설치된 제품 (버전을 못 읽은 것 포함)
            oks = list(st.get(h, {}).values())
            if used:
                state = min((i["verdict"] for i in used), key=lambda v: HOST_ORDER.get(v, 9))
            elif items or 0 in oks and 1 not in oks:
                state = "failed"
            elif 1 in oks:
                state = "unused"
            else:
                state = "unscanned"
            # 모든 서버에 이 CVE의 제품(CPE)마다 한 줄: use = 사용 / 미사용 / 확인 못함 / 점검 전
            full = []
            for p, g in prods:
                got = [i for i in used if i["product"] == p]
                if got:
                    full += [{**i, "use": "used"} for i in got]
                elif st.get(h, {}).get(g) == 1:
                    full.append({"product": p, "version": "", "source": "", "verdict": "none", "use": "unused",
                                 "reason": "이 서버에는 설치되어 있지 않습니다."})
                elif st.get(h, {}).get(g) == 0:
                    msg = next((i["reason"] for i in items if i["product"] == p and not (i["version"] or i["source"])), "")
                    full.append({"product": p, "version": "", "source": "", "verdict": "review", "use": "failed",
                                 "reason": msg or "서버에 접속하지 못했거나 점검이 실패해 확인하지 못했습니다."})
                else:
                    full.append({"product": p, "version": "", "source": "", "verdict": "pending", "use": "unscanned",
                                 "reason": "이 제품은 아직 점검하지 않았습니다. \"점검하기\"를 누르세요."})
            rows.append({"host": h, "state": state, "items": full,
                         "message": next((i["reason"] for i in items if not (i["version"] or i["source"])), "")})
        rows.sort(key=lambda x: HOST_ORDER.get(x["state"], 9))
        counts: dict[str, int] = {}
        for x in rows:
            counts[x["state"]] = counts.get(x["state"], 0) + 1
        out.append({"inventory": inv, "scanned_at": max(inv_scans) if inv_scans else None, "hosts": rows,
                    "counts": counts})
    return out


class CveCheckTarget(BaseModel):
    inventory: str = Field(max_length=64)
    hosts: list[str] | None = Field(default=None, max_length=5000)   # None이면 인벤토리의 모든 서버


class CveCheckIn(BaseModel):
    targets: list[CveCheckTarget] | None = Field(default=None, max_length=100)   # None이면 CVE 설정의 대상 전체
    vault_passwords: dict[str, str] = Field(default_factory=dict)   # 이번 점검에만 쓰고 저장하지 않음


@router.post("/api/cves/{cve_id}/check")
async def check_cve(cve_id: str, body: CveCheckIn | None = None):
    """CVE 상세의 "점검하기": 고른 인벤토리와 서버에만 이 CVE 제품의 점검 플레이북을 실행"""
    c = get_cve(cve_id)
    if not c["groups"]:
        raise HTTPException(400, "이 취약점의 제품을 점검하는 플레이북이 없습니다 (플레이북 작성 필요).")
    playbooks = list(dict.fromkeys(g["playbook"] for g in c["groups"]))
    if body is None or body.targets is None:   # 대상을 고르지 않으면 자동 점검 대상 인벤토리 전체
        if not cve_targets():
            raise HTTPException(400, "CVE 설정에서 점검할 인벤토리를 먼저 고르거나, 점검할 인벤토리를 직접 고르세요.")
        return await launch_cve_runs(playbooks)
    invs, limits = [], {}
    for t in body.targets:   # 직접 고른 경우: 자동 점검 대상이 아니어도 모든 인벤토리 가능
        inv_dir(t.inventory)
        if t.hosts is not None:
            names = set(h["name"] for g in read_inventory(inv_dir(t.inventory))["groups"] for h in g["hosts"])
            hosts = list(dict.fromkeys(h for h in t.hosts if h in names))
            if not hosts:
                continue
            if len(hosts) < len(names):
                limits[t.inventory] = ",".join(hosts)
                if len(limits[t.inventory]) > 2000:
                    raise HTTPException(400, f"{t.inventory}에서 고른 서버가 너무 많습니다. 전체를 고르거나 서버를 줄이세요.")
        invs.append(t.inventory)
    if not invs:
        raise HTTPException(400, "점검할 서버를 하나 이상 고르세요.")
    pws = {k: v for k, v in body.vault_passwords.items() if k in invs and v}
    return await launch_cve_runs(playbooks, invs, limits, pws)


@router.get("/api/cve/assets")
def cve_assets():
    targets = cve_targets()
    out = []
    with db() as conn:
        for inv in targets:
            hosts = sorted({h["name"] for g in read_inventory(INV_DIR / inv)["groups"] for h in g["hosts"]})
            assets = [dict(r) for r in conn.execute("SELECT * FROM cve_assets WHERE inventory=? ORDER BY host, product",
                                                   (inv,))]
            status = [dict(r) for r in conn.execute("SELECT * FROM cve_host_status WHERE inventory=?", (inv,))]
            for h in hosts:
                st = [s for s in status if s["host"] == h]
                out.append({"inventory": inv, "host": h,
                            "assets": [a for a in assets if a["host"] == h],
                            "failed": [{"grp": s["grp"], "message": s["message"]} for s in st if not s["ok"]],
                            "scanned_at": max((s["scanned_at"] for s in st), default=None)})
            if not hosts:
                continue
    return {"hosts": out, "targets": targets, "products": PRODUCT_LABEL}
