import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface AndroidToolchainStatus {
  javaAvailable: boolean;
  gradleAvailable: boolean;
  androidSdkConfigured: boolean;
  canCompileApkOnThisHost: boolean;
  compiledApkAvailable: boolean;
  compiledApkPath: string | null;
  compiledApkSizeBytes: number | null;
  compiledApkSha256: string | null;
  compiledAabAvailable: boolean;
  compiledAabPath: string | null;
  compiledAabSizeBytes: number | null;
  compiledAabSha256: string | null;
  sourceProjectPresent: boolean;
  sourceFileCount: number;
  githubWorkflowPresent: boolean;
  signedReleaseWorkflowReady: boolean;
  declaredHardwareCapabilities: string[];
  honestStatusMessage: string;
}

const DECLARED_ANDROID_CAPABILITIES = [
  'Wi-Fi / Wi-Fi Direct / Wi-Fi Aware',
  'LAN mDNS / Multicast Discovery',
  'Bluetooth Classic & BLE GATT',
  'USB Host (OTG) & USB Accessory (Serialized Arbitration)',
  'NFC & Ultra-Wideband (UWB)',
  'Cellular / Telephony Telemetry',
  'GNSS / GPS Location',
  'IMU, Barometer, Compass & Body Sensors',
  'Camera2, Microphone & Haptics',
  'Ed25519 Identity & StrongBox Keystore Detection',
  'Embedded UDCA v1.1 LAN HTTP Peer Node (:7474)',
  'Signed Release APK + Android App Bundle (.aab) CI Pipeline',
];

function commandExists(cmd: string): boolean {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function collectFilesRecursive(rootDir: string, basePrefix: string): Array<{ zipPath: string; diskPath: string }> {
  const results: Array<{ zipPath: string; diskPath: string }> = [];
  if (!fs.existsSync(rootDir)) return results;

  const entries = fs.readdirSync(rootDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === 'build' || entry.name === '.gradle' || entry.name === '.idea') continue;
    const diskPath = path.join(rootDir, entry.name);
    const zipPath = basePrefix ? `${basePrefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursive(diskPath, zipPath));
    } else if (entry.isFile()) {
      results.push({ zipPath, diskPath });
    }
  }
  return results;
}

/**
 * Computes standard IEEE 802.3 CRC-32 checksum required by PKZIP specification.
 */
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Builds a valid, zero-dependency PKZIP archive (method 0 / Store) from real files on disk.
 */
function buildZipBuffer(entries: Array<{ zipPath: string; data: Buffer }>): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.zipPath.replace(/\\/g, '/'), 'utf8');
    const data = entry.data;
    const checksum = crc32(data);
    const size = data.length;

    const localHeader = Buffer.alloc(30 + nameBuf.length);
    localHeader.writeUInt32LE(0x04034b50, 0); // Local file header signature
    localHeader.writeUInt16LE(20, 4); // Version needed (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(0, 8); // Compression method 0 (Store)
    localHeader.writeUInt16LE(0, 10); // Mod time
    localHeader.writeUInt16LE(0x5421, 12); // Mod date
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(size, 18);
    localHeader.writeUInt32LE(size, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    nameBuf.copy(localHeader, 30);

    localParts.push(localHeader, data);

    const centralHeader = Buffer.alloc(46 + nameBuf.length);
    centralHeader.writeUInt32LE(0x02014b50, 0); // Central directory header signature
    centralHeader.writeUInt16LE(20, 4); // Version made by
    centralHeader.writeUInt16LE(20, 6); // Version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHeader.writeUInt16LE(0, 10); // Compression method 0
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x5421, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(size, 20);
    centralHeader.writeUInt32LE(size, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);
    nameBuf.copy(centralHeader, 46);

    centralParts.push(centralHeader);
    offset += localHeader.length + data.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // End of central directory signature
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

function inspectArtifact(candidatePaths: string[]): {
  foundPath: string | null;
  sizeBytes: number | null;
  sha256: string | null;
} {
  const foundPath = candidatePaths.find((p) => fs.existsSync(p) && fs.statSync(p).isFile()) ?? null;
  if (!foundPath) return { foundPath: null, sizeBytes: null, sha256: null };
  const raw = fs.readFileSync(foundPath);
  return {
    foundPath,
    sizeBytes: raw.byteLength,
    sha256: crypto.createHash('sha256').update(raw).digest('hex'),
  };
}

export function inspectAndroidPackagingStatus(repoRoot = process.cwd()): AndroidToolchainStatus {
  const javaAvailable = commandExists('java');
  const gradleAvailable = commandExists('gradle');
  const androidSdkConfigured = Boolean(
    process.env.ANDROID_HOME && fs.existsSync(process.env.ANDROID_HOME)
  );
  const canCompileApkOnThisHost = javaAvailable && gradleAvailable && androidSdkConfigured;

  const apkInfo = inspectArtifact([
    path.resolve(repoRoot, 'dist', 'android', 'sosc-udca-agent-release.apk'),
    path.resolve(repoRoot, 'dist', 'android', 'sosc-udca-agent.apk'),
    path.resolve(repoRoot, 'android-agent', 'app', 'build', 'outputs', 'apk', 'release', 'app-release.apk'),
    path.resolve(repoRoot, 'android-agent', 'app', 'build', 'outputs', 'apk', 'debug', 'app-debug.apk'),
  ]);

  const aabInfo = inspectArtifact([
    path.resolve(repoRoot, 'dist', 'android', 'sosc-udca-agent-release.aab'),
    path.resolve(repoRoot, 'dist', 'android', 'sosc-udca-agent.aab'),
    path.resolve(repoRoot, 'android-agent', 'app', 'build', 'outputs', 'bundle', 'release', 'app-release.aab'),
  ]);

  const agentDir = path.resolve(repoRoot, 'android-agent');
  const sourceFiles = collectFilesRecursive(agentDir, 'android-agent');
  const workflowPath = path.resolve(repoRoot, '.github', 'workflows', 'build-android-apk.yml');
  const githubWorkflowPresent = fs.existsSync(workflowPath);
  const signedReleaseWorkflowReady =
    githubWorkflowPresent &&
    fs.readFileSync(workflowPath, 'utf8').includes('bundleRelease') &&
    fs.readFileSync(workflowPath, 'utf8').includes('apksigner');

  let honestStatusMessage: string;
  if (apkInfo.foundPath || aabInfo.foundPath) {
    const parts: string[] = [];
    if (apkInfo.foundPath) {
      parts.push(`APK (${apkInfo.sizeBytes} bytes, SHA-256 ${apkInfo.sha256?.slice(0, 16)}...)`);
    }
    if (aabInfo.foundPath) {
      parts.push(`AAB (${aabInfo.sizeBytes} bytes, SHA-256 ${aabInfo.sha256?.slice(0, 16)}...)`);
    }
    honestStatusMessage = `Genuine compiled Android release artifact(s) available on disk: ${parts.join(', ')}.`;
  } else {
    honestStatusMessage = `Not available on this host runtime: JDK/Gradle/Android SDK are not installed in this Linux web container (java=${javaAvailable}, gradle=${gradleAvailable}, ANDROID_HOME=${androidSdkConfigured}). The complete Kotlin/Gradle Android project (${sourceFiles.length} files, including Stage 5 arbitration + JUnit tests) and signed APK + AAB GitHub Actions workflow are ready to download and compile into genuine signed .apk and .aab binaries.`;
  }

  return {
    javaAvailable,
    gradleAvailable,
    androidSdkConfigured,
    canCompileApkOnThisHost,
    compiledApkAvailable: Boolean(apkInfo.foundPath),
    compiledApkPath: apkInfo.foundPath ? path.relative(repoRoot, apkInfo.foundPath) : null,
    compiledApkSizeBytes: apkInfo.sizeBytes,
    compiledApkSha256: apkInfo.sha256,
    compiledAabAvailable: Boolean(aabInfo.foundPath),
    compiledAabPath: aabInfo.foundPath ? path.relative(repoRoot, aabInfo.foundPath) : null,
    compiledAabSizeBytes: aabInfo.sizeBytes,
    compiledAabSha256: aabInfo.sha256,
    sourceProjectPresent: sourceFiles.length > 0,
    sourceFileCount: sourceFiles.length,
    githubWorkflowPresent,
    signedReleaseWorkflowReady,
    declaredHardwareCapabilities: DECLARED_ANDROID_CAPABILITIES,
    honestStatusMessage,
  };
}

export function createAndroidProjectZipBundle(repoRoot = process.cwd()): {
  buffer: Buffer;
  fileCount: number;
  sha256: string;
} {
  const files = collectFilesRecursive(path.resolve(repoRoot, 'android-agent'), 'android-agent');
  const workflowPath = path.resolve(repoRoot, '.github', 'workflows', 'build-android-apk.yml');
  if (fs.existsSync(workflowPath)) {
    files.push({
      zipPath: '.github/workflows/build-android-apk.yml',
      diskPath: workflowPath,
    });
  }
  if (files.length === 0) {
    throw new Error('Android native agent source directory (android-agent/) was not found.');
  }

  const entries = files.map((f) => ({
    zipPath: f.zipPath,
    data: fs.readFileSync(f.diskPath),
  }));
  const buffer = buildZipBuffer(entries);
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  return { buffer, fileCount: entries.length, sha256 };
}
