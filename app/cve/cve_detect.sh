#!/bin/sh
# Ansible Console - CVE 점검용 설치 제품/버전 확인 스크립트 (읽기 전용)
#
# 사용: sh cve_detect.sh [linux java php nodejs python nginx httpd tomcat mysql mariadb postgresql]
#       인자가 없으면 전부 확인합니다.
#
# 서비스 영향과 부하를 줄이기 위한 원칙
#  - 서비스를 시작/중지/재시작하거나 설정 파일을 바꾸지 않습니다. 읽기와 "--version" 출력만 씁니다.
#  - 가장 낮은 CPU/디스크 우선순위(nice 19, ionice idle)로 실행하고, 명령마다 10초 제한을 둡니다.
#  - 파일 시스템 전체 검색(find /)을 하지 않고, 정해진 경로와 실행 중인 프로세스 경로만 봅니다.
#  - Java는 설치 폴더의 release 파일로 버전을 읽고, 그 파일이 없을 때만 java -version을 실행합니다.
#  - Tomcat은 실제 실행되는 코드인 catalina.jar 안의 ServerInfo.properties로 버전을 읽습니다.
#  - 실행 중인 프로세스가 설치 파일보다 먼저 시작되었으면(업데이트 후 재시작 안 함) 실행중 칸을 2로 표시합니다.
#  - POSIX sh만 사용하므로 대상 서버에 Python이 없어도 됩니다.
#
# 출력 형식(한 줄에 하나): P|제품|버전|출처|실행중|경로|상세
#   실행중: 0 실행 안 함, 1 실행 중, 2 실행 중이지만 설치 파일이 그 뒤에 바뀜(재시작 필요)
#           커널은 2가 "새 커널이 설치되었지만 재부팅하지 않음"

LC_ALL=C; export LC_ALL
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/sbin"; export PATH
renice -n 19 $$ >/dev/null 2>&1
command -v ionice >/dev/null 2>&1 && ionice -c 3 -p $$ >/dev/null 2>&1

WANT=" $* "
[ -z "$*" ] && WANT=" linux java php nodejs python nginx httpd tomcat mysql mariadb postgresql "
want() { case "$WANT" in *" $1 "*) return 0;; esac; return 1; }

HAS_TIMEOUT=0; command -v timeout >/dev/null 2>&1 && HAS_TIMEOUT=1
run() { if [ "$HAS_TIMEOUT" = 1 ]; then timeout 10 "$@" 2>&1 </dev/null; else "$@" 2>&1 </dev/null; fi; }

PS_OUT=$(ps -eo args 2>/dev/null)
PS_FULL=$(ps -eo pid=,etimes=,args= 2>/dev/null)   # etimes: 프로세스가 시작된 뒤 지난 초 (procps)
NOW=$(date +%s 2>/dev/null)
running() { printf '%s\n' "$PS_OUT" | grep -F -- "$1" >/dev/null 2>&1 && echo 1 || echo 0; }

# 실행 상태: $1 프로세스 명령줄에서 찾을 문자열, $2 비교할 설치 파일
#   설치 파일의 ctime(설치/교체된 시각)이 프로세스 시작 시각보다 늦거나,
#   /proc/PID/exe가 "(deleted)"(지워진 옛 파일로 실행 중)이면 2
state() {
  [ -n "$PS_FULL" ] && [ -n "$NOW" ] || { running "$1"; return; }
  ct=$(stat -c %Z "$2" 2>/dev/null)
  st=0
  for pe in $(printf '%s\n' "$PS_FULL" | grep -F -- "$1" | grep -v -e cve_detect -e grep | awk '{print $1 ":" $2}'); do
    pid=${pe%%:*}; et=${pe#*:}; st=1
    case "$(readlink "/proc/$pid/exe" 2>/dev/null)" in *" (deleted)") echo 2; return;; esac
    if [ -n "$ct" ] && [ -n "$et" ] && [ $((NOW - et)) -lt "$ct" ]; then echo 2; return; fi
  done
  echo "$st"
}
clean() { printf '%s' "$1" | tr '|\n\r' '   '; }
emit() { printf 'P|%s|%s|%s|%s|%s|%s\n' "$1" "$(clean "$2")" "$(clean "$3")" "$4" "$(clean "$5")" "$(clean "$6")"; }
ver() { printf '%s\n' "$1" | grep -oE '[0-9]+(\.[0-9]+)+' | head -n 1; }
real() { readlink -f "$1" 2>/dev/null || echo "$1"; }

SEEN=" "
seen() { case "$SEEN" in *" $1 "*) return 0;; esac; SEEN="$SEEN$1 "; return 1; }

# 파일을 설치한 패키지 (rpm/dpkg). 패키지 관리자가 설치하지 않았으면 manual
owner() {
  f=$(real "$1")
  if command -v rpm >/dev/null 2>&1; then
    r=$(rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}' "$f" 2>/dev/null) && [ -n "$r" ] && { echo "rpm:$r"; return; }
  fi
  if command -v dpkg >/dev/null 2>&1; then
    p=$(dpkg -S "$f" 2>/dev/null | head -n 1 | cut -d: -f1)
    if [ -n "$p" ]; then echo "dpkg:$p=$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null)"; return; fi
  fi
  echo manual
}

# 실행 중인 프로세스의 실행 파일 경로 중 이름이 맞는 것
ps_bins() { printf '%s\n' "$PS_OUT" | awk '{print $1}' | grep -E "$1" | grep '^/' | sort -u; }

# --- 리눅스 (OS + 커널) ---
if want linux; then
  if [ -r /etc/os-release ]; then
    info=$( . /etc/os-release 2>/dev/null; printf '%s|%s|%s' "${ID:-}" "${VERSION_ID:-}" "${PRETTY_NAME:-}" )
    id=${info%%|*}; rest=${info#*|}; vid=${rest%%|*}; pretty=${rest#*|}
    emit os "$vid" os-release 1 "$id" "$pretty"
  elif [ -r /etc/redhat-release ]; then
    r=$(head -n 1 /etc/redhat-release); emit os "$(ver "$r")" redhat-release 1 rhel "$r"
  fi
  k=$(uname -r 2>/dev/null)
  if [ -n "$k" ]; then
    kst=1; note=$(uname -m 2>/dev/null)
    newest=$(ls -1tc /boot/vmlinuz-* 2>/dev/null | head -n 1)   # 가장 최근에 설치된 커널
    if [ -n "$newest" ] && [ "$newest" != "/boot/vmlinuz-$k" ]; then kst=2; note="새 커널 ${newest#/boot/vmlinuz-} 설치됨, 재부팅 안 함"; fi
    emit kernel "$k" uname "$kst" "" "$note"
  fi
fi

# --- Java (JVM을 실행하지 않음) ---
if want java; then
  for j in $(command -v java 2>/dev/null) /usr/lib/jvm/*/bin/java /usr/lib/jvm/*/jre/bin/java /usr/java/*/bin/java \
           /opt/*/bin/java /opt/*/jre/bin/java $(ps_bins '/java$'); do
    [ -x "$j" ] || continue
    r=$(real "$j"); seen "$r" && continue
    home=$(dirname "$(dirname "$r")")
    [ -f "$home/release" ] || { [ -f "$(dirname "$home")/release" ] && home=$(dirname "$home"); }
    v=""; impl=""
    if [ -f "$home/release" ]; then
      v=$(sed -n 's/^JAVA_VERSION="\(.*\)"/\1/p' "$home/release" | head -n 1)
      impl=$(sed -n 's/^IMPLEMENTOR="\(.*\)"/\1/p' "$home/release" | head -n 1)
    fi
    if [ -z "$v" ]; then   # release 파일이 없을 때만 JVM을 잠깐 띄워 확인 (서비스 중인 JVM과 무관)
      out=$(run "$r" -version | head -n 1)
      v=$(printf '%s' "$out" | sed -n 's/.*version "\([^"]*\)".*/\1/p')
      impl="java -version: $out"
    fi
    lib=$r; for c in "$home/lib/modules" "$home/lib/rt.jar" "$home/jre/lib/rt.jar"; do [ -f "$c" ] && { lib=$c; break; }; done
    st=$(state "$home/" "$lib"); [ "$st" = 0 ] && st=$(state "$r" "$lib")
    emit java "$v" "$(owner "$r")" "$st" "$r" "$impl"
  done
fi

# --- PHP ---
if want php; then
  for b in $(command -v php php-fpm php-cgi 2>/dev/null) /usr/bin/php[0-9]* /usr/sbin/php-fpm* /opt/remi/*/root/usr/bin/php; do
    [ -x "$b" ] || continue
    r=$(real "$b"); seen "$r" && continue
    out=$(run "$b" -v | head -n 1)
    case "$(basename "$r")" in php-fpm*) st=$(state "php-fpm: master" "$r");; *) st=0;; esac
    emit php "$(ver "$out")" "$(owner "$r")" "$st" "$r" "$out"
  done
fi

# --- Node.js ---
if want nodejs; then
  for b in $(command -v node nodejs 2>/dev/null) /usr/local/bin/node /opt/*/bin/node $(ps_bins '/node(js)?$'); do
    [ -x "$b" ] || continue
    r=$(real "$b"); seen "$r" && continue
    out=$(run "$b" --version | head -n 1)
    emit nodejs "$(ver "$out")" "$(owner "$r")" "$(state "$r" "$r")" "$r" "$out"
  done
fi

# --- Python ---
if want python; then
  for b in $(command -v python3 python python2 2>/dev/null) /usr/libexec/platform-python /usr/bin/python3.[0-9]* \
           /usr/local/bin/python3.[0-9]* /usr/bin/python2.[0-9]*; do
    [ -x "$b" ] || continue
    case "$b" in *-config|*m-config) continue;; esac
    r=$(real "$b"); seen "$r" && continue
    out=$(run "$b" -V | head -n 1)
    v=$(ver "$out"); [ -z "$v" ] && continue
    emit python "$v" "$(owner "$r")" 0 "$r" "$out"
  done
fi

# --- Nginx ---
if want nginx; then
  for b in $(command -v nginx 2>/dev/null) /usr/sbin/nginx /usr/local/nginx/sbin/nginx /opt/*/sbin/nginx \
           $(printf '%s\n' "$PS_OUT" | sed -n 's/^nginx: master process \(\/[^ ]*\).*/\1/p'); do
    [ -x "$b" ] || continue
    r=$(real "$b"); seen "$r" && continue
    out=$(run "$b" -v | head -n 1)
    emit nginx "$(ver "$out")" "$(owner "$r")" "$(state 'nginx: master' "$r")" "$r" "$out"
  done
fi

# --- Apache HTTP Server ---
if want httpd; then
  for b in $(command -v httpd apache2 2>/dev/null) /usr/sbin/httpd /usr/sbin/apache2 /usr/local/apache2/bin/httpd \
           /opt/*/bin/httpd $(ps_bins '/(httpd|apache2)$'); do
    [ -x "$b" ] || continue
    r=$(real "$b"); seen "$r" && continue
    out=$(run "$b" -v | grep -i 'server version' | head -n 1)
    [ -z "$out" ] && continue
    emit httpd "$(ver "$out")" "$(owner "$r")" "$(state "$(basename "$r")" "$r")" "$r" "$out"
  done
fi

# --- Tomcat (RELEASE-NOTES 파일로 확인) ---
if want tomcat; then
  homes=$(printf '%s\n' "$PS_OUT" | grep -oE 'catalina\.home=[^ ]+' | cut -d= -f2 | sort -u)
  for h in $homes /usr/share/tomcat* /opt/tomcat* /opt/apache-tomcat* /opt/*/tomcat* /usr/local/tomcat* /var/lib/tomcat*; do
    [ -d "$h/lib" ] || [ -f "$h/RELEASE-NOTES" ] || continue
    r=$(real "$h"); seen "$r" && continue
    v=""; how=""; jar="$r/lib/catalina.jar"
    if [ -f "$jar" ]; then   # 실제 실행되는 jar 안의 버전 정보 (jar만 바꿔 패치한 경우도 정확)
      info=org/apache/catalina/util/ServerInfo.properties
      if command -v unzip >/dev/null 2>&1; then props=$(run unzip -p "$jar" "$info")
      elif command -v bsdtar >/dev/null 2>&1; then props=$(run bsdtar -xOf "$jar" "$info")
      else props=""; fi
      v=$(printf '%s\n' "$props" | sed -n 's/^server.number=//p' | head -n 1)
      [ -z "$v" ] && v=$(printf '%s\n' "$props" | sed -n 's/^server.info=.*\///p' | head -n 1)
      [ -n "$v" ] && how="catalina.jar"
    fi
    rn=""; [ -f "$r/RELEASE-NOTES" ] && rn=$(grep -m 1 -oE 'Apache Tomcat Version [0-9.]+' "$r/RELEASE-NOTES" | grep -oE '[0-9]+(\.[0-9]+)+')
    if [ -z "$v" ] && [ -n "$rn" ]; then v=$rn; how="RELEASE-NOTES (unzip 없음)"
    elif [ -n "$rn" ] && [ "${v#"$rn"}" = "$v" ]; then how="$how, RELEASE-NOTES는 $rn (jar와 다름)"; fi
    src=manual; [ -f "$jar" ] && src=$(owner "$jar")
    st=$(state "catalina.home=$h" "$jar"); [ "$st" = 0 ] && [ "$h" != "$r" ] && st=$(state "catalina.home=$r" "$jar")
    emit tomcat "$v" "$src" "$st" "$r" "$how"
  done
fi

# --- MySQL / MariaDB (서버 실행 파일의 --version만 사용) ---
if want mysql || want mariadb; then
  found=0
  for b in $(command -v mysqld mariadbd 2>/dev/null) /usr/sbin/mysqld /usr/sbin/mariadbd /usr/libexec/mysqld \
           /usr/local/mysql/bin/mysqld /opt/*/bin/mysqld $(ps_bins '/(mysqld|mariadbd)$'); do
    [ -x "$b" ] || continue
    r=$(real "$b"); seen "$r" && continue
    out=$(run "$b" --version | head -n 1)
    p=mysql; case "$out" in *MariaDB*|*mariadb*) p=mariadb;; esac
    emit "$p" "$(ver "$out")" "$(owner "$r")" "$(state "$(basename "$r")" "$r")" "$r" "$out"; found=1
  done
  if [ "$found" = 0 ]; then   # 서버가 없으면 클라이언트만 기록
    for b in $(command -v mysql mariadb 2>/dev/null); do
      r=$(real "$b"); seen "$r" && continue
      out=$(run "$b" --version | head -n 1)
      p=mysql; case "$out" in *MariaDB*) p=mariadb;; esac
      emit "$p" "$(ver "$out")" "$(owner "$r")" 0 "$r" "client: $out"
    done
  fi
fi

# --- PostgreSQL ---
if want postgresql; then
  found=0
  for b in $(command -v postgres 2>/dev/null) /usr/pgsql-*/bin/postgres /usr/lib/postgresql/*/bin/postgres \
           /usr/local/pgsql/bin/postgres $(ps_bins '/(postgres|postmaster)$'); do
    [ -x "$b" ] || continue
    r=$(real "$b"); seen "$r" && continue
    out=$(run "$b" --version | head -n 1)
    emit postgresql "$(ver "$out")" "$(owner "$r")" "$(state "$(dirname "$r")" "$r")" "$r" "$out"; found=1
  done
  if [ "$found" = 0 ] && b=$(command -v psql 2>/dev/null); then
    out=$(run "$b" --version | head -n 1)
    emit postgresql "$(ver "$out")" "$(owner "$b")" 0 "$(real "$b")" "client: $out"
  fi
fi

echo "D|done"
exit 0
