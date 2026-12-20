# syntax=docker/dockerfile:1

FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/external-dns-vps4you ./cmd/external-dns-vps4you

FROM gcr.io/distroless/static-debian12:nonroot
USER 65532:65532
COPY --from=builder /out/external-dns-vps4you /external-dns-vps4you
EXPOSE 8888 8080
ENTRYPOINT ["/external-dns-vps4you"]
