# TwitchDrop 浏览器侧车：Node.js 22 + Firefox/Playwright + 按需 Xvfb/noVNC（零 Python）
FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        xvfb x11vnc websockify novnc curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json ./
RUN npm install --omit=dev

RUN npx playwright-core install firefox --with-deps \
    && chmod -R a+rX /ms-playwright

COPY src ./src

RUN useradd --system --create-home --uid 10001 --shell /usr/sbin/nologin twitchdrop \
    && chown -R twitchdrop:twitchdrop /app

USER twitchdrop
ENV TWITCHDROP_WORKER_BIND=0.0.0.0:9090

EXPOSE 9090

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:9090/internal/health || exit 1

CMD ["node", "src/server.mjs"]
