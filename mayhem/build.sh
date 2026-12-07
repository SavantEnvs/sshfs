#!/usr/bin/env bash
#
# mayhem/build.sh — build sshfs's fuzz driver and its unit tests.
#
# sshfs is two source files (sshfs.c, cache.c) that upstream builds with meson; meson only adds
# config.h (PACKAGE_VERSION, IDMAP_DEFAULT) and the compile defines, so this compiles them
# directly with the same defines, writing everything under mayhem/out/ (gitignored).
#
#   /mayhem/sshfs-fuzz      AFL-instrumented (afl-clang-fast) ASan+UBSan build of the unmodified
#                           sshfs main + mayhem/harness/sshfs_fuzz.c (fake FUSE kernel side, fake
#                           SFTP server). File-input; it exits like sshfs does, so it is an AFL
#                           target, not libFuzzer. It is its own reproducer (no -standalone).
#   mayhem/out/test_cache   upstream's cache.c unit tests (test/test_cache.c), normal flags.
#   mayhem/out/sshfs-oracle the same driver with normal flags, for test.sh.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${AFL_CC:=afl-clang-fast}"
export AFL_QUIET=1

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"
printf '#define PACKAGE_VERSION "3.7.7"\n#define IDMAP_DEFAULT "none"\n' > "$OUT/config.h"

DEFS="-D_REENTRANT -DHAVE_CONFIG_H -DFUSE_USE_VERSION=31 -I$OUT -I$SRC"
PKG_CFLAGS=$(pkg-config --cflags fuse3 glib-2.0 gthread-2.0)
PKG_LIBS=$(pkg-config --libs fuse3 glib-2.0 gthread-2.0)
WRAPS="-Wl,--wrap=_fuse_new_31,--wrap=fuse_mount,--wrap=fuse_unmount,--wrap=fuse_loop,--wrap=fuse_loop_mt_31"

# 1) fuzz driver: project + harness instrumented, ASan+UBSan halting, DWARF 3
# shellcheck disable=SC2086
"$AFL_CC" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $DEFS $PKG_CFLAGS -Dmain=sshfs_main \
    -c sshfs.c -o "$OUT/sshfs.fuzz.o"
# shellcheck disable=SC2086
"$AFL_CC" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $DEFS $PKG_CFLAGS -c cache.c -o "$OUT/cache.fuzz.o"
# shellcheck disable=SC2086
"$AFL_CC" $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $PKG_CFLAGS -c mayhem/harness/sshfs_fuzz.c \
    -o "$OUT/sshfs_fuzz.fuzz.o"
# shellcheck disable=SC2086
"$AFL_CC" $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUT/lsan_off.o"
# shellcheck disable=SC2086
"$AFL_CC" $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/sshfs.fuzz.o" "$OUT/cache.fuzz.o" \
    "$OUT/sshfs_fuzz.fuzz.o" "$OUT/lsan_off.o" $WRAPS $PKG_LIBS -lpthread -o /mayhem/sshfs-fuzz

# 2) test oracle builds, normal flags (meson's default debugoptimized)
# shellcheck disable=SC2086
"$CC" -O2 -g $COVERAGE_FLAGS $DEFS $PKG_CFLAGS -Dmain=sshfs_main -c sshfs.c -o "$OUT/sshfs.o"
# shellcheck disable=SC2086
"$CC" -O2 -g $COVERAGE_FLAGS $DEFS $PKG_CFLAGS -c cache.c -o "$OUT/cache.o"
# shellcheck disable=SC2086
"$CC" -O2 -g $COVERAGE_FLAGS $PKG_CFLAGS -c mayhem/harness/sshfs_fuzz.c -o "$OUT/sshfs_fuzz.o"
# shellcheck disable=SC2086
"$CC" -O2 -g $COVERAGE_FLAGS "$OUT/sshfs.o" "$OUT/cache.o" "$OUT/sshfs_fuzz.o" $WRAPS $PKG_LIBS \
    -lpthread -o "$OUT/sshfs-oracle"
# shellcheck disable=SC2086
"$CC" -O2 -g $COVERAGE_FLAGS $DEFS $PKG_CFLAGS test/test_cache.c $PKG_LIBS -lpthread \
    -o "$OUT/test_cache"
