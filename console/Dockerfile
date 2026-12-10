# syntax=docker/dockerfile:1.7
# Costorah AINEB console: the pages plus the small server that holds the service tokens.
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run lint && npm test && npm run build && npm prune --omit=dev

FROM node:22-bookworm-slim
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/server/console.ts /app/server/main.ts /app/server/oidc.ts /app/server/wizard.ts ./server/
COPY --from=build /app/dist ./dist
ENV CONSOLE_STATIC_DIR=/app/dist CONSOLE_LISTEN=0.0.0.0:8080 NODE_ENV=production
# the same unprivileged user as the engine images, so it can read the trial's secrets volume
USER 10001:10001
EXPOSE 8080
LABEL org.opencontainers.image.title="Costorah AINEB console" \
      org.opencontainers.image.description="Web console for the AINEB gateway, identity service and revocation authority" \
      org.opencontainers.image.source="https://github.com/muhammedimrans/Costorah_AINEB"
CMD ["node", "--import", "tsx", "server/main.ts"]
