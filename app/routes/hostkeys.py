"""호스트 키 API: 인벤토리 서버들의 SSH 호스트 키(fingerprint) 확인과 known_hosts 등록"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from ..hostkeys import check_writable, known_hosts_info, register, scan_inventory


router = APIRouter()


class HostKeyScanIn(BaseModel):
    hosts: list[str] | None = Field(default=None, max_length=5000)
    vault_password: str | None = Field(default=None, max_length=1024)   # 저장하지 않고 이번 계산에만 씀


class HostKeyItem(BaseModel):
    host: str = Field(max_length=255)
    fingerprints: list[str] = Field(min_length=1, max_length=10)


class HostKeyRegisterIn(BaseModel):
    items: list[HostKeyItem] = Field(min_length=1, max_length=1000)
    vault_password: str | None = Field(default=None, max_length=1024)


@router.post("/api/inventories/{name}/hostkeys")
async def scan_hostkeys(name: str, body: HostKeyScanIn):
    hosts = await scan_inventory(name, body.hosts, body.vault_password)
    counts: dict[str, int] = {}
    for h in hosts:
        counts[h["status"]] = counts.get(h["status"], 0) + 1
    return {"hosts": hosts, "counts": counts, "known_hosts": known_hosts_info()}


@router.post("/api/inventories/{name}/hostkeys/register")
async def register_hostkeys(name: str, body: HostKeyRegisterIn):
    check_writable()
    results = await register(name, [i.model_dump() for i in body.items], body.vault_password)
    return {"results": results, "ok": sum(r["ok"] for r in results), "failed": sum(not r["ok"] for r in results)}
