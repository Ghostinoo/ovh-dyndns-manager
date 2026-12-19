# syntax=docker/dockerfile:1

# Override BASE_IMAGE to pin a digest or use a local mirror/cache.
ARG BASE_IMAGE=golang:1.26-alpine

FROM ${BASE_IMAGE} AS builder

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

WORKDIR /src

# The runtime image is scratch, so the CA bundle must come from the builder.
RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# CGO is disabled, so the resulting Linux binary is statically linked. netgo and
# osusergo keep DNS and user lookup independent of libc.
RUN CGO_ENABLED=0 GOOS=linux go build \
        -trimpath \
        -tags netgo,osusergo \
        -ldflags="-s -w -buildid= -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
        -o /out/dynhost ./cmd/dynhost \
    && mkdir -p /out/etc/ssl/certs \
    && cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/ca-certificates.crt

FROM scratch

COPY --from=builder /out/etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /out/dynhost /dynhost

ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# Run as the numeric nobody user: no shell, no home directory, no root.
USER 65534:65534

ENTRYPOINT ["/dynhost"]
