"""환경 변수, 데이터 폴더 경로, 공통 상수와 이름 규칙(정규식), 로거"""
from __future__ import annotations

import logging
import os
import re
import secrets
from pathlib import Path


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


log = logging.getLogger("ansible-console")


# ansible-core 2.19 이상이 새 cryptography(46 이상)와 함께 쓰이면, 실행할 때마다
# "CryptographyDeprecationWarning: DSA is deprecated ..." 경고를 출력함 (ansible 내부의 import 때문이며 동작에는 영향 없음).
# 콘솔과 콘솔이 실행하는 ansible 명령(자식 프로세스는 환경 변수를 물려받음) 모두에서 이 경고만 숨김
_DSA_FILTER = "ignore:DSA is deprecated"
if _DSA_FILTER not in os.environ.get("PYTHONWARNINGS", ""):
    os.environ["PYTHONWARNINGS"] = ",".join(x for x in (os.environ.get("PYTHONWARNINGS", ""), _DSA_FILTER) if x)


APP_DIR = Path(__file__).resolve().parent


DATA_DIR = Path(os.environ.get("ACONSOLE_DATA_DIR", APP_DIR.parent / "data")).resolve()


INV_DIR = DATA_DIR / "inventories"


PB_DIR = DATA_DIR / "playbooks"


# CVE 점검 플레이북을 모아 두는 하위 폴더. 플레이북 이름은 "cve/파일이름.yml"
# (Ansible은 플레이북 옆의 files/를 찾으므로 이 폴더 안에 ../files를 가리키는 files 링크를 둠)
CVE_PB_FOLDER = "cve"


CVE_PB_DIR = PB_DIR / CVE_PB_FOLDER


RUN_DIR = DATA_DIR / "runs"


SECRET_DIR = DATA_DIR / ".secrets"


ARTIFACT_DIR = DATA_DIR / "artifacts"   # 실행마다 결과 파일(엑셀 등)을 모으는 폴더


FILES_DIR = PB_DIR / "files"           # 플레이북에서 쓰는 외부 파일 (Ansible이 files/를 자동으로 찾음)


KEY_DIR = DATA_DIR / "keys"             # 올린 SSH 개인 키 (폴더 0700, 파일 0600)


SCHED_KEY = DATA_DIR / "schedule.key"   # 예약 실행용 vault 비밀번호를 암호화하는 키 (0600)


# 대상 서버 호스트 키(fingerprint)를 등록하는 파일. ansible-playbook(ssh)이 기본으로 읽는
# 콘솔 실행 계정의 ~/.ssh/known_hosts. ssh 설정에서 다른 파일을 쓰면 환경 변수로 지정
KNOWN_HOSTS = Path(os.environ.get("ACONSOLE_KNOWN_HOSTS", Path.home() / ".ssh" / "known_hosts")).expanduser()


DB_PATH = DATA_DIR / "console.db"


ANSIBLE_BIN = os.environ.get("ACONSOLE_ANSIBLE_BIN", "ansible-playbook")


MAX_CONCURRENT = int(os.environ.get("ACONSOLE_MAX_CONCURRENT", "4"))


USERNAME = os.environ.get("ACONSOLE_USER", "admin")


PASSWORD = os.environ.get("ACONSOLE_PASSWORD", "")


if not PASSWORD:
    PASSWORD = secrets.token_urlsafe(12)
    log.warning("ACONSOLE_PASSWORD가 설정되지 않아 임시 비밀번호를 만들었습니다: %s", PASSWORD)


# 서버에 vault 비밀번호 파일이 설정되어 있으면 실행할 때 비밀번호를 묻지 않음
SERVER_VAULT = bool(os.environ.get("ANSIBLE_VAULT_PASSWORD_FILE") or os.environ.get("ANSIBLE_VAULT_IDENTITY_LIST"))


PB_EXTS = {".yml", ".yaml"}


NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")       # 플레이북 파일 이름


PB_NAME_RE = re.compile(rf"^(?:{CVE_PB_FOLDER}/)?[A-Za-z0-9][A-Za-z0-9._-]{{0,99}}$")   # 폴더를 포함한 플레이북 이름


INV_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")      # 인벤토리(폴더) 이름


GROUP_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


HOST_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:\[\]-]{0,252}$")


ADDR_RE = re.compile(r"^[^\s'\"=#;]{1,255}$")


VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")


MIN_VAULT_PW = 8


ACTIVE = ("queued", "running")
