FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go generate . && CGO_ENABLED=0 go build -trimpath -o /out/ . ./cmd/admin ./cmd/cleanup ./cmd/jwks ./cmd/outboxrelay ./cmd/partitions

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS backend
WORKDIR /app
COPY --from=build /out/bruger /app/bruger
COPY --from=build /out/admin /app/admin
ENTRYPOINT ["/app/bruger"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS cleanup
COPY --from=build /out/cleanup /app/cleanup
ENTRYPOINT ["/app/cleanup"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS outboxrelay
COPY --from=build /out/outboxrelay /app/outboxrelay
ENTRYPOINT ["/app/outboxrelay"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS partitions
COPY --from=build /out/partitions /app/partitions
ENTRYPOINT ["/app/partitions"]

FROM amazon/aws-cli:2.44.1@sha256:376715c9991e3370ee6580edaf4eaf488a4d9a04274b35bd9db76771f9e0d959 AS init
COPY --from=build /src/build/static /static
COPY --from=build /out/jwks /usr/local/bin/jwks
COPY deploy/init.sh /init.sh
ENTRYPOINT ["bash", "/init.sh"]
