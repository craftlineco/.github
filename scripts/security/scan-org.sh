#!/usr/bin/env bash
# Scan every repo (all branches) in a GitHub org for the malware indicators.
# Needs: gh auth login. Usage: scan-org.sh craftlineco
set -uo pipefail
ORG="${1:?org}"; W=$(mktemp -d)
for repo in $(gh repo list "$ORG" --limit 500 --json name -q '.[].name'); do
  git clone -q --no-checkout "https://github.com/$ORG/$repo.git" "$W/$repo" 2>/dev/null || { echo "skip $repo"; continue; }
  (cd "$W/$repo"; for b in $(git for-each-ref --format='%(refname:short)' refs/remotes/origin | grep -v HEAD); do
     hit=""
     git cat-file -e "$b:init" 2>/dev/null && hit+=" init-file"
     git show "$b:package.json" 2>/dev/null | grep -q 'node init' && hit+=" node-init-script"
     git show "$b:postcss.config.mjs" 2>/dev/null | awk 'length>5000{f=1} END{exit !f}' && hit+=" postcss-payload"
     git ls-tree -r --name-only "$b" | grep -qE '^\.vscode/tasks\.json$' && git show "$b:.vscode/tasks.json" | grep -qi folderOpen && hit+=" vscode-autorun"
     [[ -n "$hit" ]] && echo "INFECTED $ORG/$repo $b:$hit"; done)
done; rm -rf "$W"
