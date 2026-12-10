# syntax=docker/dockerfile:1

# --- Stage 1: Build frontend & typecheck ---
FROM node:22-bookworm-slim AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --fetch-retries=5 && npm rebuild esbuild

COPY tsconfig.json vite.config.ts vitest.config.ts index.html ./
COPY src ./src
COPY server ./server
COPY tests ./tests

RUN npm run build

# --- Stage 2: Production-only dependencies ---
FROM node:22-bookworm-slim AS prod-deps
WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
RUN npm ci --fetch-retries=5 --omit=dev && npm cache clean --force

# --- Stage 3: Python gateway dependencies ---
FROM node:22-bookworm-slim AS py-deps
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 python3-venv \
  && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
  && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt

# --- Stage 4: Minimal non-root runtime image ---
# uvicorn (main.py) is the only public listener; it serves dist/ and proxies /api to the
# Node backend, which it runs as a child process on a private loopback port.
FROM node:22-bookworm-slim AS runtime
WORKDIR /app

RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 \
  && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production \
    PATH=/opt/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PORT=8081 \
    DATABASE_PATH=/app/data/securebox.db \
    VAULT_STORAGE_DIR=/app/data/vault_storage \
    USER_STORAGE_QUOTA_BYTES=104857600 \
    SECUREBOX_BUILD=never \
    SECUREBOX_NODE_WATCH=0 \
    FORWARDED_ALLOW_IPS=127.0.0.1

COPY --from=py-deps /opt/venv /opt/venv
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY package.json main.py ./
COPY server ./server

RUN mkdir -p /app/data/vault_storage \
  && chown -R node:node /app

USER node

EXPOSE 8081
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python3 -c "import os,urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/api/health' % os.environ.get('PORT','8081'), timeout=4).status == 200 else 1)"

# Shell form so $PORT (set by most hosting platforms) is honoured; exec so uvicorn gets signals.
# --proxy-headers only trusts X-Forwarded-* from FORWARDED_ALLOW_IPS (set it to your proxy's IP/CIDR).
CMD ["sh", "-c", "exec python3 -m uvicorn main:app --host 0.0.0.0 --port \"${PORT}\" --proxy-headers --no-server-header"]
