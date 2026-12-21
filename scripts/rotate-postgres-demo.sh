#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
  echo "Usage: $0 NAMESPACE [--bootstrap | --resume VERSION]" >&2
  exit 2
fi
namespace=$1
kube=(kubectl --namespace "$namespace")
runner=deploy/rotation-runner
binary=/program/postgres-rotation

acknowledged() {
  local name=$1 pod version count=0 desired
  desired=$("${kube[@]}" get deployment "$name" -o 'jsonpath={.spec.replicas}')
  while IFS= read -r pod; do
    [[ -n "$pod" ]] || continue
    version=$("${kube[@]}" --request-timeout=4s get --raw "/api/v1/namespaces/$namespace/pods/$pod:8080/proxy/" 2>/dev/null) || return 1
    [[ "$version" == "$target" ]] || return 1
    ((count+=1))
  done < <("${kube[@]}" get pods -l "app=$name" -o 'go-template={{range .items}}{{if not .metadata.deletionTimestamp}}{{println .metadata.name}}{{end}}{{end}}')
  [[ "$count" == "$desired" && "$count" -ge 2 ]]
}

case "${2-}" in
  --bootstrap)
    target=$("${kube[@]}" exec "$runner" -- "$binary" stage)
    [[ "$target" == 1 ]]
    ;;
  --resume)
    target=${3:?missing version}
    ;;
  '')
    for name in rotation-hot rotation-roll; do
      "${kube[@]}" rollout status "deployment/$name" --timeout=45s
    done
    target=$("${kube[@]}" exec "$runner" -- "$binary" stage)
    ;;
  *) exit 2 ;;
esac
[[ "$target" =~ ^[1-9][0-9]*$ ]]
echo "Published credential version $target"
"${kube[@]}" set env deployment/rotation-roll "MINIMUM_SECRET_VERSION=$target"
deadline=$((SECONDS+120))
until acknowledged rotation-hot && acknowledged rotation-roll; do
  if ((SECONDS >= deadline)); then
    echo "Version $target has not reached every pod. Previous login is still active." >&2
    exit 1
  fi
  sleep 2
done
"${kube[@]}" rollout status deployment/rotation-roll --timeout=40s
echo "All replicas passed a database query with version $target"

if [[ "$target" != 1 ]]; then
  for attempt in {1..15}; do
    if "${kube[@]}" exec "$runner" -- "$binary" retire "$target"; then
      exit 0
    fi
    sleep 2
  done
  echo "Previous login retained. Retry with --resume $target after old sessions drain." >&2
  exit 1
fi
