# syntax=docker/dockerfile:1
FROM node:22-slim AS builder

# System deps needed to build shims (bubblewrap, gcc, openssl, python)
RUN apt-get update && apt-get install -y --no-install-recommends \
    bubblewrap \
    python3 \
    gcc \
    make \
    openssl \
    curl \
    tar \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY server ./server
COPY web ./web
COPY scripts ./scripts
COPY tsconfig.json vitest.config.ts ./

RUN npm run build

FROM node:22-slim AS runner

# Runtime deps for sandbox detonation
RUN apt-get update && apt-get install -y --no-install-recommends \
    bubblewrap \
    python3 \
    gcc \
    make \
    openssl \
    curl \
    tar \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r assay && useradd -r -g assay -d /var/lib/assay -s /sbin/nologin assay

WORKDIR /app
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/package.json ./package.json

ENV ASSAY_DATA_DIR=/var/lib/assay \
    ASSAY_HOST=127.0.0.1 \
    ASSAY_PORT=4310 \
    NODE_ENV=production

RUN mkdir -p /var/lib/assay /var/log/assay && chown -R assay:assay /var/lib/assay /var/log/assay /app

USER assay

EXPOSE 4310

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -sf http://127.0.0.1:4310/api/health || exit 1

ENTRYPOINT ["node", "--no-warnings", "dist/server/index.js"]
