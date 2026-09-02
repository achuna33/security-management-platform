# syntax=docker/dockerfile:1.7

FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -o /out/go-analysis-worker ./cmd/worker

FROM alpine:3.20
WORKDIR /app
COPY --from=build /out/go-analysis-worker /app/go-analysis-worker
EXPOSE 18085
ENTRYPOINT ["/app/go-analysis-worker"]
