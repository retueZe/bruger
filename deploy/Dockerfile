FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go generate . && CGO_ENABLED=0 go build -trimpath -o /out/ . ./cmd/cleanup

FROM gcr.io/distroless/static-debian13:nonroot AS backend
WORKDIR /app
COPY --from=build /out/bruger /app/bruger
ENTRYPOINT ["/app/bruger"]

FROM gcr.io/distroless/static-debian13:nonroot AS cleanup
COPY --from=build /out/cleanup /app/cleanup
ENTRYPOINT ["/app/cleanup"]

FROM amazon/aws-cli:2.44.1 AS init
COPY --from=build /src/build/static /static
COPY deploy/init.sh /init.sh
ENTRYPOINT ["bash", "/init.sh"]
