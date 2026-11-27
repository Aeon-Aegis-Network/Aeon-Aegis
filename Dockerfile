# ============================================================================
# Stage 1: Build & Compilation Stage
# ============================================================================
FROM node:20-alpine AS builder

WORKDIR /app

# Install build dependencies for native modules
RUN apk add --no-cache python3 make g++

# Install dependencies (including devDependencies for TypeScript)
COPY package.json package-lock.json ./
RUN npm ci

# Copy TypeScript configuration, source code, and tests
COPY tsconfig.json ./
COPY src/ ./src/
COPY tests/ ./tests/

# Compile TypeScript to /app/dist
RUN npm run build

# Prune development dependencies for minimal footprint
RUN npm prune --omit=dev

# ============================================================================
# Stage 2: Minimal Zero-Trust Runtime Stage
# ============================================================================
FROM node:20-alpine AS runner

WORKDIR /app

# Install OpenSSL for runtime mTLS certificate auto-generation
RUN apk add --no-cache openssl bash

# Environment Configuration
ENV NODE_ENV=production
ENV NODE_OPTIONS="--max-old-space-size=192"
ENV RELAY_LISTEN_HOST=0.0.0.0
ENV RELAY_P2P_PORT=9090
ENV RELAY_CONTROL_PORT=9091
ENV INGRESS_PORT=8080
ENV ORIGIN_HOST=127.0.0.1
ENV ORIGIN_PORT=8080

# Copy runtime node_modules, compiled binaries, and create certs directory
COPY --chown=node:node --from=builder /app/package.json ./
COPY --chown=node:node --from=builder /app/node_modules ./node_modules
COPY --chown=node:node --from=builder /app/dist ./dist
RUN mkdir -p /app/certs && chown -R node:node /app/certs

# Expose Public Ingress, Noise TCP relay/tunnel, and mTLS control ports
EXPOSE 8080/tcp 9090/tcp 9091/tcp

# Telemetry health check
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "import('http').then(h => h.get('http://127.0.0.1:9091/health', r => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1)))"

# Start relay node
CMD ["node", "dist/src/relay.js"]