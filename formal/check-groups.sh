#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C

# Compare the public Lean modules with the groups Pest actually discovers.
modules=$(awk '/^import Azukari\./ {print $2}' formal/Azukari.lean | sort)
groups=$(vendor/bin/pest --colors=never --list-groups | awk '$1 == "-" && $2 ~ /^Azukari\./ {print $2}' | sort)
diff -u --label 'Lean imports' --label 'Pest groups' <(echo "$modules") <(echo "$groups")
echo "Matched $(wc -l <<< "$modules") Lean modules and Pest groups."

# Some tests exercise contracts outside the model, e.g. external library behavior.
exclude=()
while read -r module; do
    exclude+=("--exclude-group=$module")
done <<< "$modules"
echo "Tests outside the Lean groups"
vendor/bin/pest --colors=never --list-tests "${exclude[@]}"
