.PHONY: generate ui test build lint-chart package linux-package
generate:
	bash scripts/generate.sh

ui:
	cd web && npm ci && npm run build

test: ui
	go test ./...

build: ui
	go build -mod=readonly -trimpath -o bin/ ./cmd/secret-manager ./cmd/conciergectl

lint-chart:
	helm lint chart
	helm lint chart -f tests/values-integrations.yaml

package: lint-chart
	helm package chart -d dist

linux-package: ui
	bash scripts/package-linux.sh amd64 arm64
