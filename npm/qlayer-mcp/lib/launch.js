// Runs a prebuilt binary (qlayer-mcp or qlayer-agent) from the platform package npm installed
// next to this one (qlayer-mcp-<platform>-<arch>, an optional dependency).
//
// The post-quantum cryptography runs in qlayer-crypto-worker, which comes from the `qlayer`
// package this one depends on (its platform package qlayer-<platform>-<arch>). Its path, and the
// path of the `qlayer` CLI, are passed in $QLAYER_CRYPTO_WORKER and $QLAYER_CLI unless already set.
// Nothing is written to stdout here: for qlayer-mcp, stdout is the MCP channel.
'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const PLATFORMS = ['darwin-arm64', 'linux-x64'];
const SOURCE = 'https://github.com/qlayerdev/qlayer-mcp#build-from-source';

function fail(name, message) {
  process.stderr.write(`${name}: ${message}\n`);
  process.exit(1);
}

function isMusl() {
  if (process.platform !== 'linux') return false;
  try {
    return !process.report.getReport().header.glibcVersionRuntime;
  } catch {
    return false;
  }
}

function packageDir(pkg, from) {
  try {
    return path.dirname(require.resolve(`${pkg}/package.json`, { paths: from }));
  } catch {
    return null;
  }
}

function executable(file) {
  try {
    fs.accessSync(file, fs.constants.X_OK);
  } catch {
    try {
      // Some installers drop the executable bit of files that are not package "bin" entries.
      fs.chmodSync(file, 0o755);
    } catch {
      // Reported when it is run.
    }
  }
  return file;
}

module.exports = function launch(name) {
  const key = `${process.platform}-${process.arch}`;
  if (!PLATFORMS.includes(key)) {
    fail(name, `no prebuilt binary for ${key} (prebuilt: ${PLATFORMS.join(', ')}). Build from source: ${SOURCE}`);
  }
  const own = packageDir(`qlayer-mcp-${key}`, [__dirname]);
  if (!own) {
    if (isMusl()) fail(name, `the prebuilt Linux binary needs glibc; this system uses musl. Build from source: ${SOURCE}`);
    const version = require('../package.json').version;
    fail(
      name,
      `the qlayer-mcp-${key} package is not installed. Either no ${key} build of qlayer-mcp ${version} is published yet ` +
        `(see https://github.com/qlayerdev/qlayer-mcp/releases, or install an earlier version), or optional dependencies ` +
        `were left out: reinstall without --omit=optional or --no-optional.`,
    );
  }
  const bin = executable(path.join(own, 'bin', name));

  const env = { ...process.env };
  // qlayer-agent oak-host writes this install's commands into the profile it makes.
  env.QLAYER_MCP_NPM_BIN = path.join(__dirname, '..', 'bin');
  const qlayer = packageDir('qlayer', [__dirname]);
  const cryptoPkg = packageDir(`qlayer-${key}`, [qlayer, __dirname].filter(Boolean));
  if (cryptoPkg) {
    if (!env.QLAYER_CRYPTO_WORKER) env.QLAYER_CRYPTO_WORKER = executable(path.join(cryptoPkg, 'bin', 'qlayer-crypto-worker'));
    if (!env.QLAYER_CLI) env.QLAYER_CLI = executable(path.join(cryptoPkg, 'bin', 'qlayer'));
  } else if (!env.QLAYER_CRYPTO_WORKER) {
    process.stderr.write(
      `${name}: the qlayer-${key} package (from the qlayer dependency) is not installed, so qlayer-crypto-worker was not found. ` +
        'Verification will report the provider as unavailable. Set QLAYER_CRYPTO_WORKER to its absolute path, or reinstall.\n',
    );
  }

  const child = spawn(bin, process.argv.slice(2), { stdio: 'inherit', env });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => child.kill(signal));
  }
  child.on('error', (e) => fail(name, `could not run ${bin}: ${e.message}`));
  child.on('exit', (code, signal) => {
    if (signal) {
      process.removeAllListeners(signal);
      process.kill(process.pid, signal);
    } else {
      process.exit(code ?? 1);
    }
  });
};
