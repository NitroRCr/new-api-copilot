# Stage 1: Build Vue 3 WebUI
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci || npm install
COPY web/ ./
RUN npm run build

# Stage 2: Build Go binary (pure Go SQLite, CGO_ENABLED=0)
FROM golang:1.24-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/copilot ./cmd/copilot

# Stage 3: Minimal runtime
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=go-builder /out/copilot /app/copilot
COPY --from=web-builder /src/web/dist /app/web/dist
RUN mkdir -p /app/data

ENV COPILOT_LISTEN_ADDR=:8090 \
    COPILOT_DB_PATH=/app/data/copilot.db \
    COPILOT_WEB_DIST=/app/web/dist

EXPOSE 8090
ENTRYPOINT ["/app/copilot"]
