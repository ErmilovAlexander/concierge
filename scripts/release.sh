#!/usr/bin/env bash
set -euo pipefail

registry=${1:?expected registry namespace, e.g. ghcr.io/example}
version=$(awk '$1 == "version:" {print $2; exit}' chart/Chart.yaml)
image="$registry/secret-manager"
chart_name=secret-manager

docker buildx build --push --tag "$image:$version" --metadata-file dist/image-metadata.json .
image_digest=$(jq -er '."containerimage.digest"' dist/image-metadata.json)
image_ref="$image@$image_digest"
[[ "$image_digest" =~ ^sha256:[a-f0-9]{64}$ ]]
syft scan "registry:$image_ref" -o cyclonedx-json=dist/secret-manager.cdx.json
cosign sign --yes "$image_ref"
cosign attest --yes --type cyclonedx --predicate dist/secret-manager.cdx.json "$image_ref"

staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
cp -R chart "$staging/chart"
python3 - "$staging/chart/values.yaml" "$image" "$image_digest" <<'PY'
import pathlib
import re
import sys

values = pathlib.Path(sys.argv[1])
updated, replacements = re.subn(
    r"(?m)^(image:\n)  repository: secret-manager\n  tag: \"\"\n  digest: \"\"$",
    lambda match: f'{match[1]}  repository: {sys.argv[2]}\n  tag: ""\n  digest: {sys.argv[3]}',
    values.read_text(),
)
if replacements != 1:
    raise SystemExit("Cannot set the released image digest in chart values")
values.write_text(updated)
PY
helm lint "$staging/chart"
helm package "$staging/chart" -d dist
helm push "dist/$chart_name-$version.tgz" "oci://$registry/charts" 2>&1 | tee dist/helm-push.log
chart_digest=$(awk '$1 == "Digest:" {print $2}' dist/helm-push.log)
[[ "$chart_digest" =~ ^sha256:[a-f0-9]{64}$ ]]
chart_ref="$registry/charts/$chart_name@$chart_digest"
cosign sign --yes "$chart_ref"

printf '%s\n%s\n' "$image_ref" "$chart_ref" > dist/release-digests.txt
