# Slim single-container image for Cloudflare Containers (lite / 256 MiB RAM).
# Build from repository root:
#   docker build --platform linux/amd64 -f deploy/cloudflare/Dockerfile -t connkit-mcp:cf .
FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS backend
ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN apt-get update && apt-get install -y --no-install-recommends \
    freerdp2-dev libpng-dev pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN mkdir -p /out \
    && cc -O2 -Wall -Wextra -Wl,--export-dynamic-symbol=connect \
       internal/rdpbackend/worker.c -o /out/connkit-rdp \
       $(pkg-config --cflags --libs freerdp2 freerdp-client2 winpr2 libpng openssl) \
    && strip /out/connkit-rdp
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/mcp ./cmd/mcp

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libfreerdp2-2 libfreerdp-client2-2 libwinpr2-2 libpng16-16 ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin connkit

COPY --from=backend /out/mcp /usr/local/bin/mcp
COPY --from=backend /out/connkit-rdp /usr/local/bin/connkit-rdp

WORKDIR /app
USER connkit

# Stateless R2 configuration mode, tuned for 256 MiB Cloudflare Containers (lite).
ENV CONNKIT_DB_DRIVER=r2 \
    CONNKIT_MCP_ADDR=:8081 \
    CONNKIT_R2_REGION=auto \
    CONNKIT_R2_KEY=connkit/config.enc.json \
    CONNKIT_R2_CACHE_TTL=60s \
    GOMEMLIMIT=200MiB \
    GOGC=50

EXPOSE 8081
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s CMD ["/usr/local/bin/mcp", "--healthcheck"]
ENTRYPOINT ["/usr/local/bin/mcp"]
