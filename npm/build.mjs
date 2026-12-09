#!/usr/bin/env node
// Writes ready-to-publish npm package directories from a GoReleaser dist dir:
//
//   node npm/build.mjs [--dist dist] [--version 1.2.3] [--out dist/npm]
//
//   dist/npm/spoor-cli            launcher (spoor-cli), optionalDependencies pinned
//   dist/npm/spoor-linux-x64      @corvus-gateway/spoor-linux-x64 with bin/spoor
//   dist/npm/spoor-linux-arm64    @corvus-gateway/spoor-linux-arm64 with bin/spoor
//
// The binaries are taken from the GoReleaser archives (spoor_<version>_linux_<arch>.tar.gz),
// after their SHA-256 has been checked against checksums.txt, so the npm packages contain
// exactly the bytes covered by the signed checksums file. The version defaults to the one
// in <dist>/metadata.json; a leading "v" is removed.
//
// Publish (release.yml): for d in spoor-linux-x64 spoor-linux-arm64 spoor-cli; do
//   npm publish --provenance --access public dist/npm/$d; done   (platform packages first)
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.dirname(here);

// npm arch name -> GoReleaser arch name
export const PLATFORMS = [
  { dir: "linux-x64", goarch: "amd64" },
  { dir: "linux-arm64", goarch: "arm64" },
];

function parseArgs(argv) {
  const opts = { dist: path.join(repo, "dist"), version: "", out: "" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const m = /^--(dist|version|out)(?:=(.*))?$/.exec(a);
    if (!m) {
      throw new Error(`unknown argument ${a}\nusage: node npm/build.mjs [--dist dir] [--version x.y.z] [--out dir]`);
    }
    opts[m[1]] = m[2] !== undefined ? m[2] : argv[++i];
    if (opts[m[1]] === undefined) throw new Error(`${a} needs a value`);
  }
  opts.out ||= path.join(opts.dist, "npm");
  return opts;
}

const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export function resolveVersion(dist, version) {
  let v = version;
  if (!v) {
    const meta = JSON.parse(fs.readFileSync(path.join(dist, "metadata.json"), "utf8"));
    v = meta.version;
  }
  v = String(v).replace(/^v/, "");
  if (!SEMVER.test(v)) throw new Error(`version ${JSON.stringify(v)} is not a semantic version`);
  return v;
}

// readChecksums parses checksums.txt ("<sha256>  <name>" per line).
export function readChecksums(file) {
  const sums = new Map();
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    const m = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(line.trim());
    if (m) sums.set(m[2], m[1]);
  }
  return sums;
}

// extractFile returns the content of one regular file of a .tar.gz archive.
export function extractFile(tgz, name) {
  const tar = gunzipSync(fs.readFileSync(tgz));
  let longName = null;
  for (let off = 0; off + 512 <= tar.length; ) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const str = (a, b) => h.subarray(a, b).toString("utf8").replace(/\0.*$/s, "");
    let fname = str(0, 100);
    const prefix = str(345, 500);
    if (prefix) fname = `${prefix}/${fname}`;
    const size = parseInt(str(124, 136).trim() || "0", 8);
    const type = String.fromCharCode(h[156] || 48);
    const body = tar.subarray(off + 512, off + 512 + size);
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === "L") {
      longName = body.toString("utf8").replace(/\0.*$/s, "");
      continue;
    }
    if (longName) {
      fname = longName;
      longName = null;
    }
    if ((type === "0" || type === "\0") && fname.replace(/^\.\//, "") === name) {
      return Buffer.from(body);
    }
  }
  throw new Error(`${name} not found in ${tgz}`);
}

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

function readJSON(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeJSON(file, obj) {
  fs.writeFileSync(file, `${JSON.stringify(obj, null, 2)}\n`);
}

function copyExtras(dst) {
  for (const f of ["LICENSE", "NOTICE"]) {
    const src = path.join(repo, f);
    if (fs.existsSync(src)) fs.copyFileSync(src, path.join(dst, f));
  }
}

export function build({ dist, version, out }) {
  const v = resolveVersion(dist, version);
  const sums = readChecksums(path.join(dist, "checksums.txt"));
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(out, { recursive: true });
  const written = [];

  for (const p of PLATFORMS) {
    const archive = `spoor_${v}_linux_${p.goarch}.tar.gz`;
    const file = path.join(dist, archive);
    if (!fs.existsSync(file)) throw new Error(`missing ${file} (run goreleaser first)`);
    const want = sums.get(archive);
    if (!want) throw new Error(`${archive} is not listed in checksums.txt`);
    const got = sha256(fs.readFileSync(file));
    if (got !== want) throw new Error(`${archive}: SHA-256 ${got} does not match checksums.txt (${want})`);
    const bin = extractFile(file, "spoor");

    const src = path.join(here, "platforms", p.dir);
    const dst = path.join(out, `spoor-${p.dir}`);
    fs.mkdirSync(path.join(dst, "bin"), { recursive: true });
    const pkg = readJSON(path.join(src, "package.json"));
    pkg.version = v;
    writeJSON(path.join(dst, "package.json"), pkg);
    fs.copyFileSync(path.join(src, "README.md"), path.join(dst, "README.md"));
    copyExtras(dst);
    fs.writeFileSync(path.join(dst, "bin", "spoor"), bin, { mode: 0o755 });
    fs.chmodSync(path.join(dst, "bin", "spoor"), 0o755);
    written.push({ name: pkg.name, dir: dst, sha256: sha256(bin) });
  }

  const src = path.join(here, "spoor-cli");
  const dst = path.join(out, "spoor-cli");
  fs.mkdirSync(path.join(dst, "bin"), { recursive: true });
  const pkg = readJSON(path.join(src, "package.json"));
  pkg.version = v;
  for (const name of Object.keys(pkg.optionalDependencies)) {
    pkg.optionalDependencies[name] = v;
  }
  const names = written.map((w) => w.name).sort();
  const deps = Object.keys(pkg.optionalDependencies).sort();
  if (JSON.stringify(names) !== JSON.stringify(deps)) {
    throw new Error(`optionalDependencies ${deps} do not match the platform packages ${names}`);
  }
  writeJSON(path.join(dst, "package.json"), pkg);
  fs.copyFileSync(path.join(src, "README.md"), path.join(dst, "README.md"));
  copyExtras(dst);
  fs.copyFileSync(path.join(src, "bin", "spoor.js"), path.join(dst, "bin", "spoor.js"));
  fs.chmodSync(path.join(dst, "bin", "spoor.js"), 0o755);
  written.push({ name: pkg.name, dir: dst });
  return { version: v, packages: written };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const res = build(parseArgs(process.argv.slice(2)));
    for (const p of res.packages) {
      console.log(`${p.name}@${res.version}  ${path.relative(process.cwd(), p.dir) || p.dir}${p.sha256 ? `  bin/spoor sha256 ${p.sha256}` : ""}`);
    }
  } catch (e) {
    console.error(`npm/build.mjs: ${e.message}`);
    process.exit(1);
  }
}
