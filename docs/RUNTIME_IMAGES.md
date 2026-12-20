# Runtime image security

All five production services use Node 26.15.1 (`nodejs-26 26.15.1-r0`, `glibc-2.44 2.44-r38`) with OpenSSL 4.0.4 (`openssl-4.0-libssl 4.0.4-r6`, remediating CVE-2026-136270 and CVE-2026-143945) from the same
digest-pinned Chainguard build. The public image and preparation image signatures
were verified with the issuer `https://token.actions.githubusercontent.com` and
identity `https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main`.

- Runtime source: `cgr.dev/chainguard/node:latest@sha256:cea8f53ea13b69521f845cf988e06b21c7b29ec7873e4d130706b6541c18b094`
- Builder/preparer: `cgr.dev/chainguard/node:latest-dev@sha256:d8e2efcb4b9f640a302fb0e23a955d9045dc239e90116b235c57f87269dcd78b`

Tags are descriptive; the digests determine the actual inputs. In a separate
preparation stage, APK performs an offline uninstall of `npm-12`, `node-gyp` and
`busybox` against a copy of the runtime filesystem. The final scratch stage copies
that complete filesystem, including its accurate APK package database and CA
bundle. It includes no package manager, npm or executable shell, runs as
`10001:10001`, and uses `/usr/bin/node`. Build tools stay outside the final image.
No vulnerable library is merely hidden from the package inventory.

The previous Debian 13 runtime contained the OpenSSL packages reported for
CVE-2026-107494/CVE-2026-124709 and the libzstd package reported for
CVE-2026-124851. The replacement uses the patched shared OpenSSL 4.0.4 packages
and has no old Debian libzstd package. Exact built artifacts must still pass the
existing complete vulnerability scan; a base-image scan alone is insufficient.

`node tools/runtime-image-check.mjs --image=api=IMAGE` starts each real image with
a read-only root, dropped capabilities, no new privileges, an isolated network
and a bounded tmpfs. It verifies version/package identity, absent tooling, real
authenticated encryption and signatures, physical SQLite commit/rollback/reopen,
and a TLS handshake that accepts the trusted test CA and rejects an untrusted
certificate. CI applies the same checks to all five built OCI artifacts before
the unchanged Trivy/unified severity gate and signed SBOM/provenance workflow.

Rollback uses the reviewed Git commit and rebuilt artifacts. Never restore a
vulnerable image to bypass a failed scan. Update both pinned inputs and their
native compatibility assertions together when moving to another runtime build.
