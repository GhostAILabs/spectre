"use strict";

const fs = require("node:fs");
const path = require("node:path");

let _nativeCache = null;

const PREBUILT_PLATFORMS_NOTE =
  "Prebuilt native verification binaries target Linux x64 & arm64 (glibc & Alpine/musl), macOS arm64, and Windows x64, while pure-JS runtime APIs (Machine, Actor, replay) work on all platforms.";

function isMusl(env = {}) {
  const platform = env.platform ?? process.platform;
  if (platform !== "linux") {
    return false;
  }

  const getReport =
    "getReport" in env
      ? env.getReport
      : process.report && typeof process.report.getReport === "function"
        ? () => {
            const excludeNetwork = process.report.excludeNetwork;
            process.report.excludeNetwork = true;
            try {
              return process.report.getReport();
            } finally {
              process.report.excludeNetwork = excludeNetwork;
            }
          }
        : null;

  if (typeof getReport === "function") {
    try {
      const raw = getReport();
      const report = typeof raw === "string" ? JSON.parse(raw) : raw;
      if (
        report &&
        typeof report === "object" &&
        report.header &&
        typeof report.header === "object"
      ) {
        return !report.header.glibcVersionRuntime;
      }
    } catch {
      // Fall back to filesystem detection when process.report is unavailable.
    }
  }

  const existsSync = env.existsSync ?? fs.existsSync;
  try {
    return Boolean(existsSync("/etc/alpine-release"));
  } catch {
    return false;
  }
}

function getNativeCandidates(env = {}) {
  const platform = env.platform ?? process.platform;
  const arch = env.arch ?? process.arch;
  const baseDir = env.baseDir ?? path.join(__dirname, "..");
  const musl =
    typeof env.isMusl === "boolean" ? env.isMusl : isMusl({ ...env, platform });

  const nodeNames = [];
  if (platform === "linux") {
    if (musl) {
      nodeNames.push(
        `spectre_js.linux-${arch}-musl.node`,
        `spectre_js.linux-${arch}.node`,
        "spectre_js.node"
      );
    } else {
      nodeNames.push(
        `spectre_js.linux-${arch}-gnu.node`,
        `spectre_js.linux-${arch}.node`,
        "spectre_js.node"
      );
    }
  } else {
    nodeNames.push(`spectre_js.${platform}-${arch}.node`, "spectre_js.node");
  }

  const candidates = nodeNames.map((name) => ({
    path: path.join(baseDir, name),
    useDlopen: false,
  }));

  const libName =
    platform === "darwin"
      ? "libspectre_js.dylib"
      : platform === "win32"
        ? "spectre_js.dll"
        : "libspectre_js.so";

  candidates.push(
    { path: path.join(baseDir, "target", "release", libName), useDlopen: true },
    { path: path.join(baseDir, "target", "debug", libName), useDlopen: true }
  );

  return candidates;
}

function resolveNativeCandidate(env = {}) {
  const existsSync = env.existsSync ?? fs.existsSync;
  const candidates = getNativeCandidates(env);
  for (const candidate of candidates) {
    if (existsSync(candidate.path)) {
      return candidate;
    }
  }
  return null;
}

function loadNativeFromPath(nativePath, useDlopen = false) {
  try {
    if (useDlopen) {
      const mod = { exports: {} };
      process.dlopen(mod, nativePath);
      return mod.exports;
    }
    return require(nativePath);
  } catch (err) {
    const detail = err && err.message ? err.message : String(err);
    throw new Error(
      `Failed to load Spectre native verification addon at ${nativePath} on ${process.platform}-${process.arch}: ${detail}. ` +
        `${PREBUILT_PLATFORMS_NOTE} ` +
        `On other platforms, build the native addon locally with \`cargo build --manifest-path bindings/typescript/Cargo.toml --release\`.`,
      { cause: err }
    );
  }
}

function getNative() {
  if (_nativeCache !== null) {
    return _nativeCache;
  }

  const resolved = resolveNativeCandidate();
  if (resolved !== null) {
    _nativeCache = loadNativeFromPath(resolved.path, resolved.useDlopen);
    return _nativeCache;
  }

  const expectedNodes = getNativeCandidates()
    .filter((c) => !c.useDlopen)
    .map((c) => path.basename(c.path))
    .join(", ");

  throw new Error(
    `Spectre native verification addon is not available for ${process.platform}-${process.arch} ` +
      `(expected one of: ${expectedNodes}). ` +
      `${PREBUILT_PLATFORMS_NOTE} ` +
      `verify(), graph(), and checkLockOrder() require a native prebuild for this platform ` +
      `(or build locally with \`cargo build --manifest-path bindings/typescript/Cargo.toml --release\`).`
  );
}

module.exports = {
  isMusl,
  getNativeCandidates,
  resolveNativeCandidate,
  getNative,
};
