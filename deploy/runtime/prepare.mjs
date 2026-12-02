import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFileSync, cpSync, mkdirSync, readFileSync, readdirSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

const root = "/runtime-root";
const libraries = ["libstdc++.so.6", "libgcc_s.so.1", "libatomic.so.1"];
const packages = ["libstdc++6", "libgcc-s1", "libatomic1", "gcc-14-base"];
const sharedObjects = process.report.getReport().sharedObjects.filter(path => path.startsWith("/"));
const allowed = /^(?:lib(?:c|m|dl|pthread)\.so\.\d+|ld[^/]*\.so\.\d+|libstdc\+\+\.so\.6|libgcc_s\.so\.1|libatomic\.so\.1)$/;

assert.match(process.version, /^v26\./);
assert.equal(process.config.variables.node_shared_openssl, false);
for (const path of sharedObjects) {
  assert.match(basename(path), allowed, "Unexpected shared dependency requires an explicit runtime review");
}
mkdirSync(root, { recursive: true });
cpSync("/nodejs", join(root, "nodejs"), { recursive: true });

for (const library of libraries) {
  const source = sharedObjects.find(path => basename(path) === library);
  assert.ok(source, "Missing required Node runtime library " + library);
  const canonical = realpathSync(source);
  const target = join(root, canonical);
  mkdirSync(dirname(target), { recursive: true });
  copyFileSync(canonical, target);
  if (basename(canonical) !== library) symlinkSync(basename(canonical), join(dirname(target), library));
}

const metadata = "/var/lib/dpkg/status.d";
mkdirSync(join(root, metadata), { recursive: true });
for (const pkg of packages) {
  const entries = readdirSync(metadata).filter(name => name === pkg || name.startsWith(pkg + "."));
  assert.ok(entries.includes(pkg), "Missing original package inventory " + pkg);
  for (const entry of entries) copyFileSync(join(metadata, entry), join(root, metadata, entry));
  const copyright = "/usr/share/doc/" + pkg + "/copyright";
  mkdirSync(dirname(join(root, copyright)), { recursive: true });
  copyFileSync(copyright, join(root, copyright));
}

// Record the actual bundled dependencies as well as the OS dependency closure.
// Node's bundled crypto and compression continue to follow upstream Node releases.
const provenance = {
  nodeVersion: process.version,
  nodeSha256: createHash("sha256").update(readFileSync(process.execPath)).digest("hex"),
  builtInVersions: process.versions,
  sharedObjects,
  copiedLibraries: libraries,
  copiedPackages: packages,
};
mkdirSync(join(root, "usr/share/ltm"), { recursive: true });
writeFileSync(join(root, "usr/share/ltm/runtime-components.json"), JSON.stringify(provenance, null, 2) + "\n");
