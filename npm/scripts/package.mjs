#!/usr/bin/env node
// Assembles the release packages from a finished build.
//
//   node npm/scripts/package.mjs platform <darwin-arm64|linux-x64> [--bin-dir target/release]
//       dist/npm/qlayer-mcp-<target>/                the platform npm package (binaries + licence texts)
//       dist/qlayer-mcp-v<version>-<target>.tar.gz   the same files for the GitHub release
//   node npm/scripts/package.mjs main
//       dist/npm/qlayer-mcp/                         the npm package users install (the launcher)
//
// The version comes from Cargo.toml. THIRD_PARTY_LICENSES.txt must have been generated first
// (cargo about generate --locked about.hbs -o THIRD_PARTY_LICENSES.txt).
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const DIST = path.join(ROOT, 'dist');
const BINARIES = ['qlayer-mcp', 'qlayer-agent'];
const TARGETS = {
  'darwin-arm64': { os: 'darwin', cpu: 'arm64', label: 'macOS on Apple silicon (13 or later)' },
  'linux-x64': { os: 'linux', cpu: 'x64', libc: 'glibc', label: 'Linux x86_64 with glibc 2.35 or later' },
};
const REPOSITORY = { type: 'git', url: 'git+https://github.com/qlayerdev/qlayer-mcp.git' };

function die(message) {
  console.error(`package.mjs: ${message}`);
  process.exit(1);
}

function cargoVersion() {
  const toml = fs.readFileSync(path.join(ROOT, 'Cargo.toml'), 'utf8');
  const section = toml.split('[workspace.package]')[1] ?? '';
  const match = section.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) die('no version in [workspace.package] of Cargo.toml');
  return match[1];
}

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i === -1 ? fallback : process.argv[i + 1];
}

function copy(from, to, mode) {
  if (!fs.existsSync(from)) die(`missing ${path.relative(ROOT, from) || from}`);
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.copyFileSync(from, to);
  if (mode) fs.chmodSync(to, mode);
}

function write(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

// Licence texts that are not in the repository: the C code bundled in aws-lc-sys, taken from
// the exact source that was built.
function licenceFiles() {
  const meta = JSON.parse(
    execFileSync('cargo', ['metadata', '--format-version', '1', '--locked'], { cwd: ROOT, maxBuffer: 64 << 20 }),
  );
  const awsLc = meta.packages.find((p) => p.name === 'aws-lc-sys');
  if (!awsLc) die('aws-lc-sys is no longer a dependency: update THIRD_PARTY_NOTICES.md and this script');
  return [
    [path.join(path.dirname(awsLc.manifest_path), 'LICENSE'), 'licenses/aws-lc-LICENSE'],
    [path.join(ROOT, 'LICENSE'), 'LICENSE'],
    [path.join(ROOT, 'THIRD_PARTY_NOTICES.md'), 'THIRD_PARTY_NOTICES.md'],
    [path.join(ROOT, 'THIRD_PARTY_LICENSES.txt'), 'THIRD_PARTY_LICENSES.txt'],
  ];
}

function platform(target) {
  const spec = TARGETS[target];
  if (!spec) die(`unknown target ${target}; expected one of ${Object.keys(TARGETS).join(', ')}`);
  const host = `${process.platform}-${process.arch}`;
  if (host !== target) die(`building ${target} packages on ${host}: build and package on the target platform`);
  const version = cargoVersion();
  const binDir = path.resolve(ROOT, arg('--bin-dir', 'target/release'));
  const name = `qlayer-mcp-${target}`;

  // The binaries must be the ones this version builds.
  for (const b of BINARIES) {
    const reported = execFileSync(path.join(binDir, b), ['--version'], { encoding: 'utf8' }).trim();
    if (reported !== `${b} ${version}`) die(`${binDir}/${b} reports "${reported}", expected "${b} ${version}"`);
  }

  const files = [...BINARIES.map((b) => [path.join(binDir, b), `bin/${b}`, 0o755]), ...licenceFiles()];
  const pkgDir = path.join(DIST, 'npm', name);
  fs.rmSync(pkgDir, { recursive: true, force: true });
  for (const [from, to, mode] of files) copy(from, path.join(pkgDir, to), mode);
  const manifest = {
    name,
    version,
    description: `The qlayer-mcp and qlayer-agent binaries for ${spec.label}. Install the qlayer-mcp package, which runs them.`,
    license: 'GPL-3.0-or-later',
    homepage: 'https://github.com/qlayerdev/qlayer-mcp#readme',
    repository: REPOSITORY,
    os: [spec.os],
    cpu: [spec.cpu],
    ...(spec.libc ? { libc: [spec.libc] } : {}),
    files: ['bin/', 'licenses/', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_LICENSES.txt'],
    preferUnplugged: true,
  };
  write(path.join(pkgDir, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  write(
    path.join(pkgDir, 'README.md'),
    `# ${name}\n\nThe \`qlayer-mcp\` and \`qlayer-agent\` binaries for ${spec.label}, version ${version}.\n\n` +
      `Do not install this package directly: \`npx qlayer-mcp\` or \`npm install -g qlayer-mcp\` installs it as needed and runs it.\n` +
      `See https://github.com/qlayerdev/qlayer-mcp for documentation and the source code.\n`,
  );

  const stem = `qlayer-mcp-v${version}-${target}`;
  const stage = path.join(DIST, 'stage', stem);
  fs.rmSync(stage, { recursive: true, force: true });
  for (const [from, to, mode] of files) copy(from, path.join(stage, to.replace(/^bin\//, '')), mode);
  copy(path.join(ROOT, 'README.md'), path.join(stage, 'README.md'));
  const archive = path.join(DIST, `${stem}.tar.gz`);
  execFileSync('tar', ['-czf', archive, '-C', path.dirname(stage), stem], {
    env: { ...process.env, COPYFILE_DISABLE: '1' },
  });
  console.log(`${path.relative(ROOT, pkgDir)}\n${path.relative(ROOT, archive)}`);
}

function main() {
  const version = cargoVersion();
  const src = path.join(ROOT, 'npm/qlayer-mcp');
  const pkgDir = path.join(DIST, 'npm', 'qlayer-mcp');
  fs.rmSync(pkgDir, { recursive: true, force: true });
  const manifest = JSON.parse(fs.readFileSync(path.join(src, 'package.json'), 'utf8'));
  manifest.version = version;
  for (const dep of Object.keys(manifest.optionalDependencies)) manifest.optionalDependencies[dep] = version;
  const listed = Object.keys(manifest.optionalDependencies).sort().join(',');
  const known = Object.keys(TARGETS).map((t) => `qlayer-mcp-${t}`).sort().join(',');
  if (listed !== known) die(`npm/qlayer-mcp/package.json optionalDependencies (${listed}) differ from the targets (${known})`);
  const server = JSON.parse(fs.readFileSync(path.join(ROOT, 'server.json'), 'utf8'));
  if (manifest.mcpName !== server.name) die(`mcpName ${manifest.mcpName} differs from server.json name ${server.name}`);
  if (server.version !== version || server.packages.some((p) => p.version !== version)) {
    die(`server.json version must be ${version} (Cargo.toml)`);
  }
  write(path.join(pkgDir, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  for (const f of ['bin/qlayer-mcp.js', 'bin/qlayer-agent.js']) copy(path.join(src, f), path.join(pkgDir, f), 0o755);
  copy(path.join(src, 'lib/launch.js'), path.join(pkgDir, 'lib/launch.js'));
  copy(path.join(ROOT, 'LICENSE'), path.join(pkgDir, 'LICENSE'));
  copy(path.join(ROOT, 'README.md'), path.join(pkgDir, 'README.md'));
  console.log(path.relative(ROOT, pkgDir));
}

const [command, target] = process.argv.slice(2);
if (command === 'platform') platform(target);
else if (command === 'main') main();
else die('usage: package.mjs platform <target> [--bin-dir dir] | package.mjs main');
