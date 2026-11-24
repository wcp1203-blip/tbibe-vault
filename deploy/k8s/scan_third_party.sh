#!/usr/bin/env bash
# Scan the third-party images the kind cluster runs (#61), for the record:
# the object storage, the Gateway and the monitoring stack. Not ours to fix,
# so this only reports; our own images are scanned, and can fail CI, in
# the `scan` job of images.yml.
#
#   bash deploy/k8s/scan_third_party.sh > report.md
#
# Run after `cluster.py up`; needs kubectl and trivy. Writes Markdown: a
# table of HIGH and CRITICAL vulnerabilities that have a fix, per image,
# then each image's list.
set -euo pipefail

context=kind-tbibe-vault
namespaces="tbibe-vault traefik monitoring"
ours="ghcr.io/wcp1203-blip/tbibe-vault-"

images=$(
  for ns in $namespaces; do
    kubectl --context "$context" -n "$ns" get pods \
      -o jsonpath='{range .items[*]}{range .spec.initContainers[*]}{.image}{"\n"}{end}{range .spec.containers[*]}{.image}{"\n"}{end}{end}'
  done | grep -v "^$ours" | sort -u
)

reports=$(mktemp -d)
echo "### Third-party images (report only)"
echo
echo "HIGH and CRITICAL vulnerabilities that already have a fix."
echo
echo "| image | critical | high |"
echo "| --- | ---: | ---: |"
i=0
for image in $images; do
  i=$((i + 1))
  out="$reports/$i.json"
  if trivy image --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed \
      --format json --output "$out" "$image" 2>"$reports/$i.err"; then
    critical=$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length' "$out")
    high=$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity == "HIGH")] | length' "$out")
    echo "| \`$image\` | $critical | $high |"
  else
    echo "| \`$image\` | scan failed | $(head -c 80 "$reports/$i.err" | tr '\n|' '  ') |"
  fi
done
echo
i=0
for image in $images; do
  i=$((i + 1))
  [ -s "$reports/$i.json" ] || continue
  echo "<details><summary><code>$image</code></summary>"
  echo
  echo '```'
  trivy convert --format table "$reports/$i.json"
  echo '```'
  echo
  echo "</details>"
done
