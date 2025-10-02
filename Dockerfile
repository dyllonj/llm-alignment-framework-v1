# Multi-stage build for Citadel AI

# Stage 1: Build Go binary
FROM golang:1.21-alpine AS go-builder

RUN apk add --no-cache git make gcc musl-dev

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN go build -ldflags="-w -s" -o citadel ./cmd/citadel

# Stage 2: Python environment
FROM python:3.11-slim AS python-builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Stage 3: Final image
FROM python:3.11-slim

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy Go binary
COPY --from=go-builder /build/citadel /usr/local/bin/citadel

# Copy Python dependencies
COPY --from=python-builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages

# Copy application files
COPY services/ ./services/
COPY configs/ ./configs/

# Create non-root user
RUN useradd -m -u 1000 citadel && chown -R citadel:citadel /app
USER citadel

# Expose ports
EXPOSE 8000 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD citadel --version || exit 1

# Default command
CMD ["citadel", "api", "--port", "8000"]