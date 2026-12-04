# syntax=docker/dockerfile:1.7
FROM golang:1.27-trixie AS goenv
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

FROM goenv AS mock-build
COPY cmd/mockllm/ ./cmd/mockllm/
RUN CGO_ENABLED=0 go build -trimpath -o /out/mockllm ./cmd/mockllm

FROM goenv AS native-build
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY deploy/build-linux-tongsuo.sh deploy/linux-tongsuo-env.sh deploy/wsl2-build.sh ./deploy/
RUN bash deploy/wsl2-build.sh gateway \
    && bash deploy/wsl2-build.sh admin \
    && bash deploy/wsl2-build.sh auditverify \
    && mkdir -p /out/native \
    && cp bin/tongsuo-linux-amd64/lib/libcrypto.so.1.1 bin/tongsuo-linux-amd64/lib/libssl.so.1.1 /out/native/ \
    && cp bin/tongsuo-linux-amd64/LICENSE bin/tongsuo-linux-amd64/LICENSE.original bin/tongsuo-linux-amd64/SOURCE /out/native/

FROM debian:trixie-slim AS service-base
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 app \
    && install -d -o app -g app -m 0700 /state
WORKDIR /app
USER app

FROM service-base AS native-runtime
COPY --from=native-build /out/native/ /app/lib/
COPY --from=native-build /src/bin/auditverify /app/auditverify

FROM native-runtime AS gateway
COPY --from=native-build /src/bin/gateway /app/gateway
ENTRYPOINT ["/app/gateway"]

FROM native-runtime AS admin
COPY --from=native-build /src/bin/admin /app/admin
ENTRYPOINT ["/app/admin"]

FROM service-base AS runtime
COPY --from=mock-build /out/mockllm /app/mockllm
EXPOSE 9001
ENTRYPOINT ["/app/mockllm"]
CMD ["-addr", ":9001"]
