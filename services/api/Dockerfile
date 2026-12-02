FROM cgr.dev/chainguard/node:latest@sha256:d33f3c8d96a230358551e4fe707ea41aad4869cee6d139315e888daa455cda05 AS runtime-base

FROM cgr.dev/chainguard/node:latest-dev@sha256:35a6eb96f6e34b540d0313255868648910d96a94486841744d01b4397dd92f86 AS build
USER 0

ENV PNPM_HOME=/pnpm
ENV PATH=$PNPM_HOME:$PATH
WORKDIR /workspace

RUN npm install --global --ignore-scripts pnpm@10.12.4 \
    && test "$(pnpm --version)" = "10.12.4"
COPY . .
RUN pnpm install --frozen-lockfile
RUN pnpm --filter @ltm/web run build \
    && pnpm --filter @ltm/api... run build \
    && pnpm --filter @ltm/api deploy --prod --legacy /runtime/api \
    && mkdir -p /runtime/api-data
RUN find /runtime/api -type d \( -name test -o -name tests -o -name __tests__ \) -prune -exec rm -rf '{}' + \
    && find /runtime/api -type f \( -name '*.test.js' -o -name '*.test.cjs' -o -name '*.test.mjs' -o -name '*.spec.js' -o -name '*.spec.cjs' -o -name '*.spec.mjs' -o -name '*.d.ts' -o -name '*.d.ts.map' -o -name '*.js.map' -o -name '*.tsbuildinfo' \) -delete \
    && find /runtime/api/node_modules/.pnpm -mindepth 1 -maxdepth 1 -type d \( -name '@types+*' -o -name 'typescript@*' -o -name 'tsx@*' \) -exec rm -rf '{}' + \
    && find /runtime/api/node_modules -name '@types' -exec rm -rf '{}' + \
    && find /runtime/api/node_modules -type l \( -name typescript -o -name tsx \) -delete \
    && node -e "const fs=require('node:fs');const file='/runtime/api/package.json';const value=JSON.parse(fs.readFileSync(file,'utf8'));delete value.devDependencies;fs.writeFileSync(file,JSON.stringify(value));" \
    && test -f /runtime/api/dist/main.js \
    && test -z "$(find /runtime/api -type f \( -name '*.test.js' -o -name '*.test.cjs' -o -name '*.test.mjs' -o -name '*.spec.js' -o -name '*.spec.cjs' -o -name '*.spec.mjs' -o -name '*.d.ts' -o -name '*.d.ts.map' -o -name '*.js.map' -o -name '*.tsbuildinfo' \) -print -quit)" \
    && test -z "$(find /runtime/api/node_modules/.pnpm -mindepth 1 -maxdepth 1 -type d \( -name '@types+*' -o -name 'typescript@*' -o -name 'tsx@*' \) -print -quit)"

FROM cgr.dev/chainguard/node:latest-dev@sha256:35a6eb96f6e34b540d0313255868648910d96a94486841744d01b4397dd92f86 AS runtime-root
USER 0
COPY --from=runtime-base / /runtime-root/
RUN apk --root /runtime-root --no-network --no-scripts del npm-12 node-gyp busybox \
    && chroot /runtime-root /usr/bin/node -e 'const a=require("node:assert/strict"),f=require("node:fs");for(const p of ["/bin/sh","/usr/bin/npm","/usr/bin/apk","/sbin/apk"])a.equal(f.existsSync(p),false,p);'

FROM scratch AS runtime
COPY --from=runtime-root /runtime-root/ /
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin
ENTRYPOINT ["/usr/bin/node"]

ENV APP_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8080
ENV LTM_DEPLOYMENT_PROFILE=distributed
WORKDIR /workspace

COPY --from=build --chown=10001:10001 /runtime/api ./services/api
COPY --from=build --chown=10001:10001 /workspace/apps/web/public ./apps/web/public
COPY --from=build --chown=10001:10001 /runtime/api-data ./.data

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/bin/node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||'8080')+'/health/ready').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))"]

CMD ["services/api/dist/main.js"]
