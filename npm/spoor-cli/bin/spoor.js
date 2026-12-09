#!/usr/bin/env node
// Launcher of the "spoor-cli" npm package ("npx spoor-cli", "sudo npx spoor-cli").
//
// The spoor binary itself is a static Go program shipped in one npm package per
// platform (@corvus-gateway/spoor-linux-x64, @corvus-gateway/spoor-linux-arm64),
// listed as optionalDependencies: npm installs only the one matching this
// machine (their package.json has "os" and "cpu"). This file finds that binary
// and runs it with the same arguments and terminal, and exits with its exit code
// (0 nothing found, 1 needs review, 2 suspicious or malicious, 3 error).
//
// No install scripts, no downloads: everything comes from the npm registry.
// SPOOR_BINARY_PATH runs another spoor binary instead (development, testing).
"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");

const EXIT_ERROR = 3;

const PACKAGES = {
  "linux x64": "@corvus-gateway/spoor-linux-x64",
  "linux arm64": "@corvus-gateway/spoor-linux-arm64",
};

// platformPackage returns the npm package holding the binary for this
// platform, or an explanation of why there is none.
function platformPackage(platform, arch) {
  const pkg = PACKAGES[platform + " " + arch];
  if (pkg) {
    return { pkg: pkg };
  }
  if (platform !== "linux") {
    const name = { darwin: "macOS", win32: "Windows" }[platform] || platform;
    return {
      message:
        "spoor checks Linux servers, so it does not run on " + name + ".\n" +
        "Run it on the server you want to check, for example:\n" +
        "  ssh your-server 'sudo npx spoor-cli'\n",
    };
  }
  return {
    message:
      "spoor is built for Linux on x86-64 (amd64) and ARM64; this machine is Linux on " + arch + ".\n" +
      "You can build it from source: https://github.com/corvus-gateway/spoor\n",
  };
}

// findBinary returns the path of the spoor binary, or throws an Error with a
// message for the user.
function findBinary(env, platform, arch) {
  if (env.SPOOR_BINARY_PATH) {
    return env.SPOOR_BINARY_PATH;
  }
  const p = platformPackage(platform, arch);
  if (!p.pkg) {
    const err = new Error(p.message);
    err.unsupported = true;
    throw err;
  }
  try {
    return require.resolve(p.pkg + "/bin/spoor");
  } catch (e) {
    throw new Error(
      "The spoor binary for this machine (" + p.pkg + ") is not installed.\n" +
      "It is an optional dependency of spoor-cli; it is skipped when npm runs with\n" +
      "--no-optional / --omit=optional or when the lock file was made on another platform.\n" +
      "Try: npx --yes spoor-cli@latest\n"
    );
  }
}

// isScan tells whether the arguments run a scan (the default command), the only
// case where running without root gives an incomplete answer.
function isScan(argv) {
  const first = argv[0];
  if (first === undefined || first === "scan") {
    return argv.indexOf("-h") < 0 && argv.indexOf("-help") < 0 && argv.indexOf("--help") < 0;
  }
  return first.charAt(0) === "-" && ["-h", "-help", "--help", "--version"].indexOf(first) < 0;
}

function isRoot() {
  return typeof process.getuid === "function" && process.getuid() === 0;
}

// run starts spoor and resolves to its exit code. When spoor is killed by a
// signal the code is 128 + the signal number, like a shell reports it.
function run(argv, env, opts) {
  opts = opts || {};
  const stderr = opts.stderr || process.stderr;
  let bin;
  try {
    bin = findBinary(env, opts.platform || process.platform, opts.arch || process.arch);
  } catch (e) {
    stderr.write(e.message);
    return Promise.resolve(EXIT_ERROR);
  }
  const root = opts.root !== undefined ? opts.root : isRoot();
  if (!root && isScan(argv) && !env.SPOOR_NO_ROOT_HINT) {
    stderr.write(
      "spoor: not running as root, so some places cannot be read and the result is incomplete.\n" +
      "       For a full check run: sudo npx spoor-cli" + (argv.length ? " " + argv.join(" ") : "") + "\n\n"
    );
  }
  return spawn(bin, argv, env, opts.stdio || "inherit").catch(function (err) {
    if (err.code !== "EACCES") {
      throw err;
    }
    // some npm versions or unpack tools drop the executable bit
    fs.chmodSync(bin, 0o755);
    return spawn(bin, argv, env, opts.stdio || "inherit");
  }).then(function (res) {
    if (res.signal) {
      return 128 + (os.constants.signals[res.signal] || 0);
    }
    return res.status === null ? EXIT_ERROR : res.status;
  }, function (err) {
    stderr.write("spoor: cannot run " + bin + ": " + err.message + "\n");
    return EXIT_ERROR;
  });
}

const FORWARD = ["SIGINT", "SIGTERM", "SIGHUP"];

// spawn runs bin with the same terminal and forwards termination signals sent
// to the launcher (a Ctrl-C in the terminal reaches both, which is harmless).
function spawn(bin, argv, env, stdio) {
  return new Promise(function (resolve, reject) {
    const child = childProcess.spawn(bin, argv, { stdio: stdio, env: env });
    const handlers = {};
    FORWARD.forEach(function (sig) {
      handlers[sig] = function () {
        try {
          child.kill(sig);
        } catch (e) {
          // already gone
        }
      };
      process.on(sig, handlers[sig]);
    });
    function done() {
      FORWARD.forEach(function (sig) {
        process.removeListener(sig, handlers[sig]);
      });
    }
    child.on("error", function (err) {
      done();
      reject(err);
    });
    child.on("exit", function (status, signal) {
      done();
      resolve({ status: status, signal: signal });
    });
  });
}

module.exports = { platformPackage: platformPackage, findBinary: findBinary, isScan: isScan, run: run, PACKAGES: PACKAGES };

if (require.main === module) {
  run(process.argv.slice(2), process.env, {}).then(function (code) {
    process.exitCode = code;
  });
}
