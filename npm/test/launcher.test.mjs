// Tests of the spoor-cli launcher (npm/spoor-cli/bin/spoor.js) and npm/build.mjs.
// Run: node --test npm/test/
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const npmDir = path.dirname(here);
const launcherPath = path.join(npmDir, "spoor-cli", "bin", "spoor.js");
const launcher = createRequire(import.meta.url)(launcherPath);

const tmpdirs = [];
after(() => tmpdirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));

function tmpdir(prefix = "spoor-npm-test-") {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpdirs.push(d);
  return d;
}

// fakeSpoor writes a shell script that prints its arguments and exits with $FAKE_EXIT.
function fakeSpoor(dir) {
  const bin = path.join(dir, "spoor");
  fs.writeFileSync(bin, '#!/bin/sh\nprintf "%s\\n" "$@"\n[ -n "$FAKE_KILL" ] && kill -"$FAKE_KILL" $$\nexit "${FAKE_EXIT:-0}"\n', { mode: 0o755 });
  return bin;
}

function runLauncher(args, env) {
  return spawnSync(process.execPath, [launcherPath, ...args], {
    env: { PATH: process.env.PATH, ...env },
    encoding: "utf8",
  });
}

test("platform packages: linux x64 and arm64 map to the published names", () => {
  assert.equal(launcher.platformPackage("linux", "x64").pkg, "@corvus-gateway/spoor-linux-x64");
  assert.equal(launcher.platformPackage("linux", "arm64").pkg, "@corvus-gateway/spoor-linux-arm64");
});

test("unsupported platforms get a friendly message, not a stack trace", () => {
  const mac = launcher.platformPackage("darwin", "arm64");
  assert.equal(mac.pkg, undefined);
  assert.match(mac.message, /spoor checks Linux servers/);
  assert.match(mac.message, /macOS/);
  assert.match(launcher.platformPackage("win32", "x64").message, /spoor checks Linux servers, so it does not run on Windows/);
  assert.match(launcher.platformPackage("linux", "riscv64").message, /riscv64/);
});

test("unsupported platform: run() prints the message and exits 3", async () => {
  let out = "";
  const code = await launcher.run([], {}, { platform: "darwin", arch: "arm64", stderr: { write: (s) => (out += s) } });
  assert.equal(code, 3);
  assert.match(out, /spoor checks Linux servers/);
});

test("missing platform package: explains the optional dependency", () => {
  assert.throws(() => launcher.findBinary({}, "linux", "x64"), /optional dependency/);
});

test("package names in the launcher match the platform package templates", () => {
  const names = ["linux-x64", "linux-arm64"].map(
    (d) => JSON.parse(fs.readFileSync(path.join(npmDir, "platforms", d, "package.json"), "utf8")).name,
  );
  assert.deepEqual(names.sort(), Object.values(launcher.PACKAGES).sort());
  const cli = JSON.parse(fs.readFileSync(path.join(npmDir, "spoor-cli", "package.json"), "utf8"));
  assert.deepEqual(Object.keys(cli.optionalDependencies).sort(), names.sort());
  assert.equal(cli.bin.spoor, "bin/spoor.js");
  assert.equal(cli.scripts, undefined, "spoor-cli must not have install scripts");
});

test("arguments and exit code are passed through", () => {
  const dir = tmpdir();
  const bin = fakeSpoor(dir);
  const r = runLauncher(["scan", "--json", "a b"], { SPOOR_BINARY_PATH: bin, FAKE_EXIT: "2", SPOOR_NO_ROOT_HINT: "1" });
  assert.equal(r.status, 2);
  assert.equal(r.stdout, "scan\n--json\na b\n");
  assert.equal(r.stderr, "");
});

test("not root: hint for scans only, and spoor still runs", { skip: process.getuid?.() === 0 }, () => {
  const dir = tmpdir();
  const bin = fakeSpoor(dir);
  let r = runLauncher(["--json"], { SPOOR_BINARY_PATH: bin, FAKE_EXIT: "1" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /sudo npx spoor-cli --json/);
  assert.equal(r.stdout, "--json\n");
  r = runLauncher(["version"], { SPOOR_BINARY_PATH: bin });
  assert.equal(r.status, 0);
  assert.equal(r.stderr, "");
});

test("isScan: default command and scan, not version/checks/help", () => {
  assert.ok(launcher.isScan([]));
  assert.ok(launcher.isScan(["scan"]));
  assert.ok(launcher.isScan(["--json"]));
  for (const a of [["version"], ["checks"], ["--help"], ["-h"], ["scan", "-h"], ["--version"], ["status"]]) {
    assert.ok(!launcher.isScan(a), a.join(" "));
  }
});

test("a binary killed by a signal gives 128+n", () => {
  const dir = tmpdir();
  const bin = fakeSpoor(dir);
  const r = runLauncher([], { SPOOR_BINARY_PATH: bin, FAKE_KILL: "TERM", SPOOR_NO_ROOT_HINT: "1" });
  assert.equal(r.status, 128 + os.constants.signals.SIGTERM);
});

test("a binary without the executable bit is made executable", () => {
  const dir = tmpdir();
  const bin = fakeSpoor(dir);
  fs.chmodSync(bin, 0o644);
  const r = runLauncher(["x"], { SPOOR_BINARY_PATH: bin, SPOOR_NO_ROOT_HINT: "1" });
  assert.equal(r.status, 0);
  assert.equal(r.stdout, "x\n");
});

test("a binary that cannot run: error message and exit 3", () => {
  const r = runLauncher([], { SPOOR_BINARY_PATH: "/nonexistent/spoor", SPOOR_NO_ROOT_HINT: "1" });
  assert.equal(r.status, 3);
  assert.match(r.stderr, /cannot run \/nonexistent\/spoor/);
});

// A fake GoReleaser dist dir with two archives, checksums.txt and metadata.json.
function fakeDist(version) {
  const dist = tmpdir();
  for (const arch of ["amd64", "arm64"]) {
    const stage = tmpdir("spoor-stage-");
    fs.writeFileSync(path.join(stage, "spoor"), `binary-${arch}`, { mode: 0o755 });
    fs.writeFileSync(path.join(stage, "README.md"), "readme");
    execFileSync("tar", ["-czf", path.join(dist, `spoor_${version}_linux_${arch}.tar.gz`), "-C", stage, "README.md", "spoor"]);
  }
  const sums = fs
    .readdirSync(dist)
    .map((f) => `${createHash("sha256").update(fs.readFileSync(path.join(dist, f))).digest("hex")}  ${f}`)
    .join("\n");
  fs.writeFileSync(path.join(dist, "checksums.txt"), `${sums}\n`);
  fs.writeFileSync(path.join(dist, "metadata.json"), JSON.stringify({ version }));
  return dist;
}

test("build.mjs writes three packages with pinned versions and the archived binaries", async () => {
  const { build } = await import(path.join(npmDir, "build.mjs"));
  const dist = fakeDist("1.2.3");
  const out = path.join(dist, "npm");
  const res = build({ dist, version: "", out });
  assert.equal(res.version, "1.2.3");
  const cli = JSON.parse(fs.readFileSync(path.join(out, "spoor-cli", "package.json"), "utf8"));
  assert.equal(cli.version, "1.2.3");
  assert.deepEqual(Object.values(cli.optionalDependencies), ["1.2.3", "1.2.3"]);
  for (const [dir, arch] of [["spoor-linux-x64", "amd64"], ["spoor-linux-arm64", "arm64"]]) {
    const pkg = JSON.parse(fs.readFileSync(path.join(out, dir, "package.json"), "utf8"));
    assert.equal(pkg.version, "1.2.3");
    const bin = path.join(out, dir, "bin", "spoor");
    assert.equal(fs.readFileSync(bin, "utf8"), `binary-${arch}`);
    assert.equal(fs.statSync(bin).mode & 0o777, 0o755);
  }
  assert.ok(fs.existsSync(path.join(out, "spoor-cli", "bin", "spoor.js")));
});

test("build.mjs: --version v1.2.3 is accepted, a non-semver version is not", async () => {
  const { build } = await import(path.join(npmDir, "build.mjs"));
  const dist = fakeDist("1.2.3");
  assert.equal(build({ dist, version: "v1.2.3", out: path.join(dist, "o") }).version, "1.2.3");
  assert.throws(() => build({ dist, version: "latest", out: path.join(dist, "o") }), /not a semantic version/);
});

test("build.mjs refuses an archive that does not match checksums.txt", async () => {
  const { build } = await import(path.join(npmDir, "build.mjs"));
  const dist = fakeDist("1.2.3");
  fs.appendFileSync(path.join(dist, "spoor_1.2.3_linux_arm64.tar.gz"), "tampered");
  assert.throws(() => build({ dist, version: "", out: path.join(dist, "o") }), /does not match checksums.txt/);
});
