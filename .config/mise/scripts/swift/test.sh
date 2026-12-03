#!/usr/bin/env bash
# Shared test runner for `swift:testing` tasks.
# Reads `SWIFT_PACKAGE_PATH`, `SWIFT_BUILD_ARGS`, and `SWIFT_TEST_ARGS`.
# Takes `--shard`, `--filter`, and `--skip` flags.
set -euo pipefail

pkg_args=()
if [ -n "${SWIFT_PACKAGE_PATH:-}" ]; then
  pkg_args=(--package-path "${SWIFT_PACKAGE_PATH}")
fi

build_args=()
if [ -n "${SWIFT_BUILD_ARGS:-}" ]; then
  read -r -a build_args <<<"${SWIFT_BUILD_ARGS}"
fi

test_args=()
if [ -n "${SWIFT_TEST_ARGS:-}" ]; then
  read -r -a test_args <<<"${SWIFT_TEST_ARGS}"
fi

filter_args=()
skip_args=()
if [ -n "${usage_filter:-}" ]; then
  filter_args+=(--filter "${usage_filter}")
fi
if [ -n "${usage_skip:-}" ]; then
  skip_args+=(--skip "${usage_skip}")
fi

if [ -z "${usage_shard:-}" ]; then
  exec swift test \
    ${pkg_args[@]+"${pkg_args[@]}"} \
    ${build_args[@]+"${build_args[@]}"} \
    ${test_args[@]+"${test_args[@]}"} \
    ${filter_args[@]+"${filter_args[@]}"} \
    ${skip_args[@]+"${skip_args[@]}"}
fi

if [[ ! ${usage_shard} =~ ^[1-9][0-9]*/[1-9][0-9]*$ ]]; then
  echo "invalid shard ${usage_shard}; expected i/N (1-based)" >&2
  exit 2
fi
shard_idx=$((10#${usage_shard%/*}))
shard_count=$((10#${usage_shard#*/}))
if [ "$shard_idx" -gt "$shard_count" ]; then
  echo "invalid shard ${usage_shard}; expected 1 <= i <= N" >&2
  exit 2
fi

swift build --build-tests \
  ${pkg_args[@]+"${pkg_args[@]}"} \
  ${build_args[@]+"${build_args[@]}"}

# Keep whole suites together when no filter is set.
# When `--filter` is set, keep exact test names so shards stay narrow.
# Filtered tests from one suite may then run in separate shard runs.
units=$(
  swift test --skip-build --list-tests \
    ${pkg_args[@]+"${pkg_args[@]}"} \
    ${build_args[@]+"${build_args[@]}"} \
    ${filter_args[@]+"${filter_args[@]}"} \
    ${skip_args[@]+"${skip_args[@]}"} |
    awk -v filtered="${usage_filter:+1}" '
      /^[A-Za-z_][A-Za-z0-9_]*\./ {
        line = $0
        dot = index(line, ".")
        target = substr(line, 1, dot - 1)
        rest = substr(line, dot + 1)
        paren = index(rest, "(")
        head = paren > 0 ? substr(rest, 1, paren - 1) : rest
        slash = index(head, "/")
        subdot = index(head, ".")
        sep = 0
        if (slash > 0 && (subdot == 0 || slash < subdot)) sep = slash
        else if (subdot > 0) sep = subdot
        if (sep > 0 && filtered == "") {
          print "S\t" target "." substr(head, 1, sep - 1)
        } else {
          print "T\t" line
        }
      }
    ' | LC_ALL=C sort -u
)

pattern=$(
  printf '%s\n' "$units" | awk -F '\t' -v idx="$shard_idx" -v count="$shard_count" '
    function escape_re(s, out, i, c) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (index(".^$*+?()[]{}|\\", c) > 0) out = out "\\" c
        else out = out c
      }
      return out
    }
    NF == 2 {
      if ((n % count) == (idx - 1)) {
        esc = escape_re($2)
        pat = ($1 == "S") ? ("^" esc "[./]") : ("^" esc "$")
        out = (out == "") ? pat : (out "|" pat)
      }
      n++
    }
    END { print out }
  '
)

if [ -z "$pattern" ]; then
  echo "Shard ${usage_shard}: no test units matched."
  exit 0
fi

exec swift test --skip-build \
  ${pkg_args[@]+"${pkg_args[@]}"} \
  ${build_args[@]+"${build_args[@]}"} \
  ${test_args[@]+"${test_args[@]}"} \
  ${skip_args[@]+"${skip_args[@]}"} \
  --filter "$pattern"
