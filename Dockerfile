FROM node:20-alpine
WORKDIR /app
# Copy source first. node_modules is excluded by .dockerignore, so a local
# stub node_modules/ can never overwrite the real install (the 2.0.0-2.0.2 bug).
COPY package.json ./
COPY . ./
# Clean install AFTER copy, from package.json only.
# Do NOT use `npm ci`: a stale package-lock.json generated from a local stub
# install lists jsonwebtoken with no dependencies, so `npm ci` installs the
# real jsonwebtoken tarball but omits its dep `jws` -> "Cannot find module 'jws'"
# at runtime -> container Restarting loop. Deleting the lock forces a fresh resolve.
RUN rm -rf node_modules package-lock.json \
  && npm install --omit=dev --no-audit --no-fund \
  && node -e "require('jsonwebtoken'); require('jws'); require('express'); console.log('deps ok: jsonwebtoken + jws present')"
ENV NODE_ENV=production PORT=8080
EXPOSE 8080
# Non-root, distroless-style hardening: run as node user, read-only root where possible
USER node
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD wget -qO- http://127.0.0.1:8080/api/v1/health || exit 1
CMD ["node", "server.js"]
