FROM cgr.dev/chainguard/node:latest@sha256:9be8f1228797c783f2f6ea80692b3bb9897eb6872cedda432fa2fc3af5c9c962 AS runtime-base

FROM cgr.dev/chainguard/node:latest-dev@sha256:6d1871318cfdb895583da8a0dd64d3453719f3d102d665f9d7928f61c0b5b735 AS build
USER 0

ENV PNPM_HOME=/pnpm
ENV PATH=$PNPM_HOME:$PATH
WORKDIR /workspace

RUN npm install --global --ignore-scripts pnpm@10.12.4 \
    && test "$(pnpm --version)" = "10.12.4"
COPY . .
RUN pnpm install --frozen-lockfile \
    && pnpm --filter @ltm/migrator deploy --prod --legacy /runtime/migrator

FROM cgr.dev/chainguard/node:latest-dev@sha256:6d1871318cfdb895583da8a0dd64d3453719f3d102d665f9d7928f61c0b5b735 AS runtime-root
USER 0
COPY --from=runtime-base / /runtime-root/
RUN apk --root /runtime-root --no-network --no-scripts del npm-12 node-gyp busybox \
    && chroot /runtime-root /usr/bin/node -e 'const a=require("node:assert/strict"),f=require("node:fs");for(const p of ["/bin/sh","/usr/bin/npm","/usr/bin/apk","/sbin/apk"])a.equal(f.existsSync(p),false,p);'

FROM scratch AS runtime
COPY --from=runtime-root /runtime-root/ /
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin

ENV APP_ENV=production
WORKDIR /workspace

COPY --from=build --chown=10001:10001 /runtime/migrator ./services/migrator
COPY --from=build --chown=10001:10001 /workspace/infra/postgres/migrations ./infra/postgres/migrations

USER 10001:10001
ENTRYPOINT ["/usr/bin/node", "services/migrator/src/main.mjs"]
CMD ["--profile=production", "--manifest=/workspace/infra/postgres/migrations/manifest.json"]
