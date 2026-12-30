FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/idempiere-mcp ./cmd/idempiere-mcp

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/idempiere-mcp /idempiere-mcp

ENV PORT=8080
EXPOSE 8080

USER nonroot:nonroot
ENTRYPOINT ["/idempiere-mcp"]
