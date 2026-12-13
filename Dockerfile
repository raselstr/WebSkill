FROM node:24-alpine

# Install CLI tools needed for Postgres backup, SSH remote nodes, and Docker control
RUN apk add --no-cache postgresql17-client docker-cli openssh-client ca-certificates

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY src ./src
COPY public ./public
COPY scripts ./scripts
COPY .env.example ./.env.example

RUN mkdir -p /app/data /app/data/backups && chown -R node:node /app

EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8443/healthz || exit 1

CMD ["node", "src/server.js"]
