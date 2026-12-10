# syntax=docker/dockerfile:1.7
# aineb-waf: OWASP Coraza v3.3.3 + OWASP CRS v4 (coraza-coreruleset v4.24.0) as a sidecar for the AINEB gateway.
# The WAF API has no authentication, so it listens on loopback only: run it in the gateway's network namespace
# (Compose: network_mode "service:gateway"; Kubernetes: a second container in the gateway pod).

FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum main.go ./
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o /out/aineb-waf .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/aineb-waf /aineb-waf
LABEL org.opencontainers.image.title="Costorah AINEB WAF sidecar" \
      org.opencontainers.image.source="https://github.com/muhammedimrans/Costorah_AINEB"
ENTRYPOINT ["/aineb-waf"]
CMD ["-listen", "127.0.0.1:8099"]
