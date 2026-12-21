#!/usr/bin/env bash
# Runs locally the same checks as .github/workflows/checks.yml:
#   1. terraform fmt (whole repo)  2. terraform init + validate per root module
#   3. yamllint on every YAML file 4. gitleaks over the full git history
# Needs: terraform >= 1.5, yamllint, gitleaks >= 8.19. Exits non-zero on the first failure.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

echo "==> terraform fmt"
terraform fmt -check -recursive -diff

echo "==> terraform validate"
# Every directory that holds .tf files is its own root module.
git ls-files '*.tf' | xargs -n1 dirname | sort -u | while read -r dir; do
  echo "--- ${dir}"
  terraform -chdir="${dir}" init -backend=false -input=false -no-color >/dev/null
  terraform -chdir="${dir}" validate -no-color
done

echo "==> yamllint"
git ls-files '*.yml' '*.yaml' | xargs yamllint --strict

echo "==> gitleaks (full history)"
gitleaks git --redact --verbose --config .gitleaks.toml .

echo "All checks passed."
