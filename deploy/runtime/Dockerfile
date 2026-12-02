FROM gcr.io/distroless/nodejs26-debian13:nonroot@sha256:077050cf9333a4f9e51239fa2d51edb4cb1d31047eb23bfc428a2b33218ddb98 AS runtime-dependencies
USER 0:0
COPY deploy/runtime/prepare.mjs /prepare-runtime.mjs
RUN ["/nodejs/bin/node", "/prepare-runtime.mjs"]

FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:4006ac92504be607b70de01d1f64f38288c69fcd8faa820f6d3aed266ea32ac5 AS runtime
COPY --from=runtime-dependencies /runtime-root/ /
USER 10001:10001
ENTRYPOINT ["/nodejs/bin/node"]
