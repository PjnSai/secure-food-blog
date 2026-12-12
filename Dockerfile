# Container image for the app. Used for local development on any computer
# (docker compose up) and built and scanned in CI. Render still runs the app
# with its native Node runtime (render.yaml), so this changes nothing live.
#
#   docker build -t secure-food-blog .            production image
#   docker build --target test -t sfb-test .      image that can run npm test

ARG NODE_VERSION=22

# ---- dependencies only (cached until package*.json change) ----
FROM node:${NODE_VERSION}-bookworm-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# ---- test image: the app plus its tests ----
FROM deps AS test
COPY --chown=node:node . .
USER node
CMD ["npm", "test"]

# ---- production image ----
FROM node:${NODE_VERSION}-bookworm-slim AS production
# Security fixes Debian has released since the base image was built, and
# no npm, npx or corepack: the running app only needs node, and their bundled
# packages would otherwise ship (with their own known problems) in the image.
RUN apt-get update \
 && apt-get upgrade -y \
 && rm -rf /var/lib/apt/lists/* \
    /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
ENV NODE_ENV=production \
    PORT=3000
WORKDIR /app
COPY --from=deps --chown=node:node /app/node_modules ./node_modules
COPY --chown=node:node . .
# Nothing the running app doesn't need. Uploads live in the database.
RUN rm -rf tests docs docker .github && mkdir -p public/uploads && chown node:node public/uploads
# Never run as root inside the container.
USER node
EXPOSE 3000
# Uses Node itself (the slim image has no curl). /healthz says "ok" and
# touches nothing else.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "index.js"]
