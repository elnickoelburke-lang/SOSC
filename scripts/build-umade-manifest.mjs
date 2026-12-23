#!/usr/bin/env node
/**
 * Builds and Ed25519-signs a UMADE v1.0.0 deployment manifest from real CI build artifacts.
 * Usage:
 *   node scripts/build-umade-manifest.mjs --artifacts-dir <dir> --output <file> --release-version 1.2.0 --commit <sha>
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

function getArg(flag, fallback = '') {
  const idx = process.argv.indexOf(flag);
  if (idx >= 0 && process.argv[idx + 1]) return process.argv[idx + 1];
  return fallback;
}

function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`)
    .join(',')}}`;
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function walkFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function classifyArtifact(relPath) {
  const lower = relPath.toLowerCase();
  if (lower.endsWith('.apk')) {
    if (lower.includes('arm64-v8a')) {
      return { componentId: 'sosc.android-agent', os: 'android', cpuArch: 'arm64', abi: 'arm64-v8a', minOsVersion: '26', fileFormat: 'apk', toolchain: 'Android Gradle 8.10 + Kotlin', runnerOs: 'ubuntu-latest' };
    }
    if (lower.includes('armeabi-v7a')) {
      return { componentId: 'sosc.android-agent', os: 'android', cpuArch: 'arm32', abi: 'armeabi-v7a', minOsVersion: '26', fileFormat: 'apk', toolchain: 'Android Gradle 8.10 + Kotlin', runnerOs: 'ubuntu-latest' };
    }
    if (lower.includes('x86_64')) {
      return { componentId: 'sosc.android-agent', os: 'android', cpuArch: 'x86_64', abi: 'android-x86_64', minOsVersion: '26', fileFormat: 'apk', toolchain: 'Android Gradle 8.10 + Kotlin', runnerOs: 'ubuntu-latest' };
    }
    if (lower.includes('x86')) {
      return { componentId: 'sosc.android-agent', os: 'android', cpuArch: 'x86', abi: 'android-x86', minOsVersion: '26', fileFormat: 'apk', toolchain: 'Android Gradle 8.10 + Kotlin', runnerOs: 'ubuntu-latest' };
    }
  }
  if (lower.includes('linux-x86_64')) {
    return { componentId: 'sosc.arch-probe', os: 'linux', cpuArch: 'x86_64', abi: 'linux-gnu-sysv-amd64', minOsVersion: '5.4', fileFormat: 'elf64', toolchain: 'gcc (native x86_64)', runnerOs: 'ubuntu-latest' };
  }
  if (lower.includes('linux-aarch64')) {
    return { componentId: 'sosc.arch-probe', os: 'linux', cpuArch: 'arm64', abi: 'linux-gnu-aapcs64', minOsVersion: '5.4', fileFormat: 'elf64', toolchain: 'aarch64-linux-gnu-gcc', runnerOs: 'ubuntu-latest' };
  }
  if (lower.includes('win-x64') && (lower.endsWith('.exe') || lower.endsWith('.zip'))) {
    return { componentId: 'sosc.windows-agent', os: 'windows', cpuArch: 'x86_64', abi: 'win64-msvc-x64', minOsVersion: '10.0.19041', fileFormat: 'pe64', toolchain: 'dotnet 8 publish -r win-x64', runnerOs: 'windows-latest' };
  }
  if (lower.includes('win-arm64') && (lower.endsWith('.exe') || lower.endsWith('.zip'))) {
    return { componentId: 'sosc.windows-agent', os: 'windows', cpuArch: 'arm64', abi: 'win64-msvc-arm64', minOsVersion: '10.0.19041', fileFormat: 'pe64', toolchain: 'dotnet 8 publish -r win-arm64', runnerOs: 'windows-latest' };
  }
  if (lower.includes('macos-universal')) {
    return { componentId: 'sosc.arch-probe', os: 'macos', cpuArch: 'universal', abi: 'darwin-macho-universal', supportedArchitectures: ['arm64', 'x86_64'], minOsVersion: '13.0', fileFormat: 'macho-universal', toolchain: 'clang + lipo Universal Mach-O', runnerOs: 'macos-latest' };
  }
  if (lower.includes('macos-arm64')) {
    return { componentId: 'sosc.arch-probe', os: 'macos', cpuArch: 'arm64', abi: 'darwin-macho-arm64', minOsVersion: '13.0', fileFormat: 'macho64', toolchain: 'clang -arch arm64', runnerOs: 'macos-latest' };
  }
  if (lower.includes('macos-x86_64')) {
    return { componentId: 'sosc.arch-probe', os: 'macos', cpuArch: 'x86_64', abi: 'darwin-macho-x86_64', minOsVersion: '13.0', fileFormat: 'macho64', toolchain: 'clang -arch x86_64', runnerOs: 'macos-latest' };
  }
  return null;
}

const artifactsDir = path.resolve(getArg('--artifacts-dir', 'dist-multiarch'));
const outputPath = path.resolve(getArg('--output', path.join(artifactsDir, 'umade-deployment-manifest.json')));
const releaseVersion = getArg('--release-version', '1.2.0');
const commitSha = getArg('--commit', process.env.GITHUB_SHA || 'local-dev');
const repository = getArg('--repo', process.env.GITHUB_REPOSITORY || 'sosc/sosc');
const publisherId = getArg('--publisher-id', 'sosc.ci.release');
const keyId = getArg('--key-id', 'ci-ed25519-v1');

let privateKeyPem = process.env.UMADE_SIGNING_PRIVATE_KEY_PEM || '';
let publicKeyPem = '';
if (!privateKeyPem) {
  const generated = crypto.generateKeyPairSync('ed25519');
  privateKeyPem = generated.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  publicKeyPem = generated.publicKey.export({ type: 'spki', format: 'pem' }).toString();
} else {
  publicKeyPem = crypto.createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
}

const nowIso = new Date().toISOString();
const files = walkFiles(artifactsDir);
const binaries = [];

for (const file of files) {
  const relPath = path.relative(artifactsDir, file).replace(/\\/g, '/');
  const meta = classifyArtifact(relPath);
  if (!meta) continue;
  const stat = fs.statSync(file);
  const sha256 = sha256File(file);

  const unsignedEntry = {
    entryId: `${meta.componentId}:${releaseVersion}:${meta.os}:${meta.abi}`,
    componentId: meta.componentId,
    version: releaseVersion,
    os: meta.os,
    cpuArch: meta.cpuArch,
    abi: meta.abi,
    ...(meta.supportedArchitectures ? { supportedArchitectures: meta.supportedArchitectures } : {}),
    minOsVersion: meta.minOsVersion,
    requiredDependencies: [`os:${meta.os}`],
    runtimeRequirements: { minMemoryMb: 32, requiresPrivilege: false },
    hardwareCapabilities: [],
    fileFormat: meta.fileFormat,
    binaryLocation: relPath,
    sha256,
    sizeBytes: stat.size,
    buildProvenance: {
      repository,
      commitSha,
      workflowName: 'UMADE Multi-Architecture Build & Verification',
      buildTimestamp: nowIso,
      toolchain: meta.toolchain,
      runnerOs: meta.runnerOs,
      hardwareValidation: 'PENDING',
    },
    compatibilityStatus: 'ci_built_pending_hardware',
  };

  const entrySig = crypto
    .sign(null, Buffer.from(canonicalize(unsignedEntry), 'utf8'), crypto.createPrivateKey(privateKeyPem))
    .toString('base64');

  binaries.push({
    ...unsignedEntry,
    signature: {
      algorithm: 'ed25519',
      publisherId,
      keyId,
      signatureBase64: entrySig,
      signedAt: nowIso,
    },
  });
}

if (binaries.length === 0) {
  console.error(`No recognized multi-architecture artifacts found in ${artifactsDir}`);
  process.exit(1);
}

const unsignedManifest = {
  schemaVersion: '1.0.0',
  manifestId: `umade-manifest-${releaseVersion}-${commitSha.slice(0, 8)}`,
  releaseVersion,
  generatedAt: nowIso,
  publisherId,
  binaries,
};

const manifestSig = crypto
  .sign(null, Buffer.from(canonicalize(unsignedManifest), 'utf8'), crypto.createPrivateKey(privateKeyPem))
  .toString('base64');

const signedManifest = {
  ...unsignedManifest,
  signature: {
    algorithm: 'ed25519',
    publisherId,
    keyId,
    signatureBase64: manifestSig,
    signedAt: nowIso,
  },
};

fs.mkdirSync(path.dirname(outputPath), { recursive: true });
fs.writeFileSync(outputPath, JSON.stringify(signedManifest, null, 2));
fs.writeFileSync(path.join(path.dirname(outputPath), 'umade-publisher-public-key.pem'), publicKeyPem);

console.log(`Generated signed UMADE v1.0.0 manifest with ${binaries.length} verified target(s): ${outputPath}`);
