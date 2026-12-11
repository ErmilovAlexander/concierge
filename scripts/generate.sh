#!/usr/bin/env bash
set -euo pipefail

googleapis=3b06bccc228bfd98c4405bd745ba688604ecc8be
include_dir=$(mktemp -d)
trap 'rm -rf -- "$include_dir"' EXIT
mkdir -p "$include_dir/google/api" gen
for source in annotations http; do
  curl -fsSL "https://raw.githubusercontent.com/googleapis/googleapis/$googleapis/google/api/$source.proto" \
    -o "$include_dir/google/api/$source.proto"
done

protoc -I api -I "$include_dir" \
  --go_out=gen --go_opt=paths=source_relative \
  --go-grpc_out=gen --go-grpc_opt=paths=source_relative \
  --grpc-gateway_out=gen --grpc-gateway_opt=paths=source_relative \
  --openapiv2_out=gen --openapiv2_opt=allow_merge=true,merge_file_name=secret-manager \
  api/manager/v1/manager.proto
