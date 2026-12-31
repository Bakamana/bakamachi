FROM node:22-alpine

WORKDIR /app
COPY . .

RUN node scripts/build.mjs

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4173

VOLUME ["/app/data"]
EXPOSE 4173

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/healthz || exit 1

CMD ["node", "start.mjs"]
