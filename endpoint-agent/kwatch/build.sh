#!/bin/sh
# mint-kwatch 정적 실행 파일 빌드(Debian·Ubuntu: clang, bpftool, libbpf-dev, libelf-dev, zlib1g-dev, libzstd-dev).
# 커널 BTF로 vmlinux.h를 만들고 CO-RE로 컴파일한다. 대상 커널의 적재·연결은 실행 파일의 --check로 확인한다.
set -eu
cd "$(dirname "$0")"
out=${1:-../mint-kwatch}
[ -f vmlinux.h ] || bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -c kwatch.bpf.c -o kwatch.bpf.o
llvm-strip -g kwatch.bpf.o 2>/dev/null || true
bpftool gen skeleton kwatch.bpf.o name kwatch_bpf > kwatch.skel.h
mkdir -p "$(dirname "$out")"
cc -O2 -Wall -static -I. kwatch.c -o "$out" -lbpf -lelf -lz -lzstd
strip "$out"
rm -f kwatch.bpf.o kwatch.skel.h
sha256sum "$out"
