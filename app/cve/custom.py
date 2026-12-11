"""사용자가 작성한 CVE 플레이북 찾기: CVE ID 연결, 제품(vendor:product) 연결, 자동 판정 가능 여부

자동 판정 형식 (콘솔 기본 점검 플레이북과 같음)
  플레이북이 결과 파일 {{ console_artifact_dir }}/cve_scan.json 을 아래 형식으로 저장하면, 실행이 끝난 뒤 콘솔이
  읽어 그 제품이 나오는 모든 CVE를 NVD 영향 버전 범위로 판정함
    {"products": ["vendor:product", ...],
     "hosts": {"서버": {"ok": true, "lines": ["P|vendor:product|버전|출처|0||설명"], "msg": ""}}}
  - products: 이번에 점검한 제품. 여기 있는 제품의 이전 결과는 이번 결과로 바뀜
  - ok: 점검이 끝났으면 true (설치 안 됨도 true, 줄 없음), 접속/점검 실패면 false (추가 확인 필요)
  - lines: 설치된 제품마다 한 줄. 출처가 rpm:/dpkg:로 시작하면 배포판 패키지(백포트 가능)로 보고 "추가 확인 필요"
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..playbooks import playbook_files, playbook_name


CVE_IN_TEXT_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


# 플레이북 주석에 적는 제품 줄. 예: "# cve-products: siemens:simatic_braumat, apache:struts"
# "플레이북 작성"에서 고른 CPE 제품(vendor:product)이 들어가며, 같은 제품의 다른 CVE에도 이 플레이북을 연결함
CVE_PRODUCTS_RE = re.compile(r"^[ \t]*#[ \t]*cve-products:[ \t]*(.+)$", re.M | re.I)


# 제품 키 "vendor:product" (CPE 값이라 영문 소문자, 숫자, 기호. 공백, 쉼표, ':', '|'는 쓸 수 없음)
CUSTOM_KEY_RE = re.compile(r"^[^\s:|,]{1,100}:[^\s:|,]{1,100}$")


# 결과 파일 이름. 내용에 이 이름이 있는 플레이북을 "자동 판정되는 플레이북"으로 봄
SCAN_FILE = "cve_scan.json"


def product_key(vendor: str, product: str) -> str:
    return f"{vendor}:{product}".lower()


def custom_key(value: object) -> str | None:
    """결과 파일이나 주석의 제품 값 -> 제품 키. 형식이 맞지 않으면 None"""
    k = str(value).strip().lower()
    return k if CUSTOM_KEY_RE.match(k) else None


@dataclass
class CustomIndex:
    by_id: dict[str, list[str]] = field(default_factory=dict)        # CVE ID -> 플레이북
    by_product: dict[str, list[str]] = field(default_factory=dict)   # "vendor:product" -> 플레이북
    judgeable: set[str] = field(default_factory=set)                 # 판정 형식(cve_scan.json)으로 저장하는 플레이북
    with_products: set[str] = field(default_factory=set)             # 제품 줄이 있는 플레이북


def custom_playbook_index() -> CustomIndex:
    """사용자가 작성한 플레이북 찾기. CVE 폴더와 플레이북 폴더 모두 보며, 콘솔이 만든 cve-*.yml은 제외
    - CVE ID: 내용(주석 포함)에 CVE ID가 적힌 플레이북 (이름을 바꿔도 찾음)
    - 제품: "# cve-products:" 주석 줄에 적힌 CPE 제품. 같은 제품이 나오는 다른 CVE에도 연결됨"""
    idx = CustomIndex()
    for f in playbook_files():
        if f.name.startswith("cve-"):
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        name = playbook_name(f)
        for cid in sorted({m.upper() for m in CVE_IN_TEXT_RE.findall(text)}):
            idx.by_id.setdefault(cid, []).append(name)
        keys = {k for m in CVE_PRODUCTS_RE.finditer(text) for k in map(custom_key, m.group(1).split(",")) if k}
        for k in sorted(keys):
            idx.by_product.setdefault(k, []).append(name)
        if keys:
            idx.with_products.add(name)
        if SCAN_FILE in text:
            idx.judgeable.add(name)
    return idx


def uncategorized_keys(matches: list[dict]) -> set[str]:
    """콘솔 기본 점검 플레이북이 없는 CPE 제품의 키"""
    return {product_key(m["vendor"], m["product"]) for m in matches if not m.get("category")}


def custom_for(cve_id: str, products: list[str], idx: CustomIndex) -> tuple[list[str], dict[str, list[str]]]:
    """한 CVE에 연결되는 사용자 플레이북. (전체 목록, {제품: [플레이북]})  products: "vendor product" 목록"""
    per_product = {}
    for p in products:
        vendor, _, product = p.partition(" ")
        k = product_key(vendor, product)
        if k in idx.by_product:
            per_product[k] = idx.by_product[k]
    names = list(dict.fromkeys([*idx.by_id.get(cve_id, []), *(n for lst in per_product.values() for n in lst)]))
    return names, per_product


def judge_playbooks(keys: set[str], idx: CustomIndex) -> list[tuple[str, str]]:
    """제품 키마다 자동 판정되는 사용자 플레이북. [(제품 키, 플레이북)]"""
    return [(k, n) for k in sorted(keys) for n in idx.by_product.get(k, []) if n in idx.judgeable]
