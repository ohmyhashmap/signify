# Opsional: gunakan jika ingin pin versi Go 1.26 secara eksplisit di Render.
FROM golang:1.26-alpine AS builder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /bin/server ./cmd/server

FROM alpine:3.21
RUN apk --no-cache add ca-certificates tzdata
WORKDIR /app
COPY --from=builder /bin/server /app/server

EXPOSE 8080
CMD ["/app/server"]
