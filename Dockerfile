FROM --platform=$BUILDPLATFORM node:24.14.0-alpine AS ui
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci --no-audit --no-fund
COPY web/build.mjs ./
COPY web/src/ ./src/
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26.10-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/web/dist /src/web/dist
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/secret-manager ./cmd/secret-manager
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/postgres-rotation ./cmd/postgres-rotation
RUN CGO_ENABLED=0 GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/engines-demo ./cmd/engines-demo

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /out/secret-manager /secret-manager
COPY --from=build /out/postgres-rotation /postgres-rotation
COPY --from=build /out/engines-demo /engines-demo
USER 65532:65532
EXPOSE 8443 8444 9090
ENTRYPOINT ["/secret-manager"]
CMD ["serve"]
