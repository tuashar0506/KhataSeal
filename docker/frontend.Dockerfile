FROM node:24-slim AS build
RUN npm install --global bun@1.4.5
WORKDIR /app
COPY frontend/package.json frontend/bun.lock ./
RUN bun install --frozen-lockfile
COPY frontend ./
RUN bun run build
FROM caddy:2-alpine
RUN addgroup -g 1000 khata && adduser -D -u 1000 -G khata khata \
    && chown -R khata:khata /data /config
COPY --from=build /app/dist /srv
COPY Caddyfile /etc/caddy/Caddyfile
USER khata
EXPOSE 8443 8080
