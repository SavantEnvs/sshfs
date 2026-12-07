#!/usr/bin/env bash
#
# mayhem/test.sh — sshfs's functional checks (everything built by mayhem/build.sh, normal flags):
#   1. upstream's cache.c unit tests (test/test_cache.c, TAP output; one CTRF test per case)
#   2. known-answer runs of the unmodified sshfs main against a scripted SFTP server
#      (mayhem/out/sshfs-oracle = the fuzz driver built without sanitizers): the listing, link
#      target, file data, statfs numbers and write size sshfs reports must match the server's
#      replies, a zero-length reply must be rejected, an idmap file must be parsed.
# exit 0 = pass.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}


OUT="$SRC/mayhem/out"
for f in "$OUT/test_cache" "$OUT/sshfs-oracle"; do
  [ -x "$f" ] || { echo "missing $f — run mayhem/build.sh first" >&2; emit_ctrf "tap+sshfs-known-answer" 0 1; exit 1; }
done

passed=0 failed=0

# 1) upstream unit tests (TAP)
tap=$("$OUT/test_cache" 2>&1); rc=$?
echo "$tap"
plan=$(sed -n 's/^1\.\.\([0-9]*\)$/\1/p' <<<"$tap" | head -1)
ok=$(grep -c '^ok ' <<<"$tap" || true)
nok=$(grep -c '^not ok ' <<<"$tap" || true)
passed=$((passed + ok)); failed=$((failed + nok))
if [ -z "$plan" ] || [ "$plan" -ne $((ok + nok)) ] || [ "$rc" -ne 0 ]; then
  echo "not ok - test_cache: plan '${plan:-none}', $ok ok + $nok not ok, exit $rc"
  failed=$((failed + 1))
fi

# 2) known-answer runs of sshfs against the scripted server
work=$(mktemp -d "${TMPDIR:-/tmp}/sshfs-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
seeds="$SRC/mayhem"
run() { (cd "$work" && timeout 60 "$OUT/sshfs-oracle" "$@" 2>&1); }
check() { # name, expected line (fixed string), output
  if grep -qxF -- "$2" <<<"$3"; then echo "ok - $1"; passed=$((passed + 1));
  else echo "not ok - $1: no line '$2'"; failed=$((failed + 1)); fi
}

out=$(run sftp "$seeds/sshfs-sftp/testsuite/session")
echo "$out" | sed 's/^/#   /'
check "getattr /"         "getattr / = 0 mode=40755 size=4096 uid=1000 gid=1000" "$out"
check "readdir file"      "readdir entry: file mode=100644" "$out"
check "readdir link"      "readdir entry: link mode=120777" "$out"
check "readdir sub"       "readdir entry: sub mode=40755" "$out"
check "readdir result"    "readdir / = 0" "$out"
check "attr cache"        "getattr /file = 0 mode=100644 size=11 uid=1000 gid=1000" "$out"
check "readlink"          "readlink /link = 0 target" "$out"
check "read data"         "read /file = 11 data=hello world" "$out"
check "read at EOF"       "read2 /file = 0" "$out"
check "statvfs extension" "statfs / = 0 bsize=4096 blocks=1000" "$out"
check "create"            "create /new = 0" "$out"
check "write"             "write /new = 5" "$out"
check "mkdir"             "mkdir /d = 0" "$out"
check "posix-rename"      "rename = 0" "$out"

out=$(run sftp "$seeds/sshfs-sftp/testsuite/zero-len-reply")
check "zero-length reply rejected" "bad reply len: 0" "$out"

out=$(run idmap "$seeds/sshfs-idmap/testsuite/passwd" -o sshfs_debug)
check "idmap passwd-format uid" "root: remote uid 0 => local uid 0" "$out"
check "idmap passwd-format gid" "root: remote gid 0 => local gid 0" "$out"

printf -- '-V\n' > "$work/cli"
out=$(cd "$work" && timeout 60 "$OUT/sshfs-oracle" cli "$work/cli" 2>/dev/null)
check "cli -V" "SSHFS version 3.7.7" "$out"

emit_ctrf "tap+sshfs-known-answer" "$passed" "$failed"
