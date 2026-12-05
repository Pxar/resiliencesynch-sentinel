FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev || npm install --omit=dev
COPY . .
ENV NODE_ENV=production PORT=8080
EXPOSE 8080
# Non-root, distroless-style hardening: run as node user, read-only root where possible
USER node
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:8080/api/v1/health || exit 1
CMD ["node", "server.js"]
