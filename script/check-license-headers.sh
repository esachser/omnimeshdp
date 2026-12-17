#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fails when a tracked source file has no license header. Generated files are skipped.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

missing=0
while IFS= read -r -d '' file; do
  start=$(head -n 5 -- "$file")
  if [[ $start == *"// Code generated"* ]]; then
    continue
  fi
  if [[ $start != *"SPDX-License-Identifier: GPL-3.0-or-later"* ]]; then
    echo "missing license header: $file"
    missing=1
  fi
done < <(git ls-files -z -- '*.go' '*.proto' '*.ps1' '*.py' '*.sh' '*.yml' '*.yaml')

if ((missing)); then
  echo 'Start each file with a comment: SPDX-License-Identifier: GPL-3.0-or-later'
  exit 1
fi
