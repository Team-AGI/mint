#!/usr/bin/env bash
# 내 PC 연결 — 이 파일 하나를 실행하고 권한 확인에 응하면 끝난다.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BOOTSTRAP="$HERE/bootstrap.py"
if [[ $(uname -s) == Darwin ]]; then
  exec /bin/bash "$HERE/install-macos.sh" "$@"
fi
PYTHON=
for candidate in /usr/bin/python3 /usr/bin/python3.{12,11,10} /usr/local/bin/python3.{12,11,10}; do
  [[ -x $candidate ]] || continue
  real="$(readlink -f -- "$candidate")" || continue
  [[ $real == /usr/bin/python3.* || $real == /usr/local/bin/python3.* ]] || continue
  # This interpreter runs as root. Ignore employee-owned or writable installations and PATH shims.
  trusted=1
  for path in "$real" /usr /usr/bin /usr/local /usr/local/bin; do
    [[ -e $path ]] || continue
    read -r owner mode <<<"$(stat -Lc '%u %a' -- "$path")"
    if [[ $owner != 0 || -z $mode ]] || (( (8#$mode & 022) != 0 )); then trusted=0; break; fi
  done
  [[ $trusted == 1 ]] || continue
  if "$candidate" -I -S -B -c 'import sys, ssl; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    PYTHON="$candidate"
    break
  fi
done
if [[ -z $PYTHON ]]; then
  OS_NAME="$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -sr)"
  echo "이 PC(${OS_NAME})에 관리자가 설치한 호환 Python이 없습니다. 시스템 Python 3.10 이상 또는 Python 3.10~3.12가 필요합니다." >&2
  exit 2
fi

if [[ ${EUID} -ne 0 ]]; then
  command -v sudo >/dev/null || { echo "관리자 권한이 필요합니다. root로 실행하세요." >&2; exit 2; }
  # The one elevation: sudo keeps SUDO_USER, which is the employee this device is connected for.
  exec sudo -p "관리자 권한 확인 - %u 비밀번호: " "$PYTHON" -I -B "$BOOTSTRAP" "$@"
fi
# -B: the kit sits in the employee's own folder, and root-owned __pycache__ there is something they
# cannot delete afterwards.
exec "$PYTHON" -I -B "$BOOTSTRAP" "$@"
