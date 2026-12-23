# Hardened non-root static container for VulnLens (with real HTTP security headers).
# Build: docker build -t vulnlens .
# Run:   docker run --rm -p 8080:8080 --read-only --tmpfs /tmp:rw,noexec,nosuid vulnlens
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npx vite build --base=./ && npm run size

FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:8080/ || exit 1
USER 101
