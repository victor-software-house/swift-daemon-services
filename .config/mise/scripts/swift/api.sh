#!/usr/bin/env bash
set -euo pipefail

if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  git fetch --quiet --unshallow --tags origin
fi

tag=$(
  git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname |
    grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' |
    head -n 1 || true
)
if [ -z "$tag" ]; then
  echo "notice: no v<major>.<minor>.<patch> tag exists; nothing to compare"
  exit 0
fi

echo "Comparing the API with $tag"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
if swift package diagnose-api-breaking-changes "$tag" 2>&1 | tee "$log"; then
  exit 0
fi
if ! grep -q 'API breakage' "$log"; then
  echo "✘ diagnose-api-breaking-changes failed without reporting an API breakage" >&2
  exit 1
fi

[[ $tag =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]
tag_major=${BASH_REMATCH[1]}
tag_minor=${BASH_REMATCH[2]}

if [ "$tag_major" -eq 0 ]; then
  levels='minor|major'
else
  levels='major'
fi

declared=$(
  git ls-files -- '.changeset/*.md' | while read -r fragment; do
    awk -v levels="$levels" '
      /^---[[:space:]]*$/ { fence++; next }
      fence == 1 && $0 ~ (":[[:space:]]*\"?(" levels ")\"?[[:space:]]*$") {
        print FILENAME ": " $0
      }
    ' "$fragment"
  done
)
if [ -n "$declared" ]; then
  echo "The next release allows the break, by:"
  echo "$declared"
  exit 0
fi

if [ -f VERSION ]; then
  version=$(tr -d '[:space:]' <VERSION)
  if [[ $version =~ ^([0-9]+)\.([0-9]+)\. ]]; then
    major=${BASH_REMATCH[1]}
    minor=${BASH_REMATCH[2]}
    if [ "$major" -gt "$tag_major" ] ||
      { [ "$tag_major" -eq 0 ] && [ "$major" -eq 0 ] && [ "$minor" -gt "$tag_minor" ]; }; then
      echo "The next release allows the break: VERSION is $version, past $tag"
      exit 0
    fi
  else
    echo "✘ VERSION does not start with <major>.<minor>.: $version" >&2
    exit 1
  fi
fi

echo "✘ API breaks since $tag; add a .changeset fragment at $levels or restore the API" >&2
exit 1
