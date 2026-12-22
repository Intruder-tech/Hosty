# core-api container image: static binary on distroless, non-root, read-only friendly.
FROM golang:1.26.12-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/core-api ./cmd/core-api

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/core-api /core-api
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["/core-api", "healthcheck"]
ENTRYPOINT ["/core-api"]
