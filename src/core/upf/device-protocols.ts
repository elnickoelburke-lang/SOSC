import dgram from 'node:dgram';
import fs from 'node:fs/promises';
import net from 'node:net';
import { DecodedProtocolFrame, ProtocolReceiverAdapter, UniversalNormalizedMessage } from './types.js';

// ============================================================================
// 1. ADB Binary SYNC Protocol (STAT / LIST / SEND / RECV / DATA / DONE / OKAY / FAIL)
// ============================================================================

const ADB_SYNC_COMMANDS = new Set(['STAT', 'LIST', 'SEND', 'RECV', 'DATA', 'DONE', 'OKAY', 'FAIL', 'QUIT']);

export function buildAdbSyncFrame(command: string, payload?: Buffer | string, numericArg?: number): Buffer {
  const cmd = command.toUpperCase();
  if (!ADB_SYNC_COMMANDS.has(cmd) || cmd.length !== 4) {
    throw new Error(`Unsupported ADB SYNC command "${command}".`);
  }
  const body =
    payload === undefined ? Buffer.alloc(0) : Buffer.isBuffer(payload) ? payload : Buffer.from(payload, 'utf8');
  const hdr = Buffer.alloc(8);
  hdr.write(cmd, 0, 4, 'ascii');
  hdr.writeUInt32LE(numericArg !== undefined ? numericArg >>> 0 : body.length >>> 0, 4);
  return Buffer.concat([hdr, body]);
}

export function buildAdbSyncSendSequence(remotePath: string, modeOctal: number, fileBytes: Buffer, mtimeSec?: number): Buffer[] {
  const frames: Buffer[] = [];
  frames.push(buildAdbSyncFrame('SEND', `${remotePath},${modeOctal}`));
  const chunkSize = 65536;
  for (let off = 0; off < fileBytes.length; off += chunkSize) {
    frames.push(buildAdbSyncFrame('DATA', fileBytes.subarray(off, Math.min(fileBytes.length, off + chunkSize))));
  }
  frames.push(buildAdbSyncFrame('DONE', undefined, mtimeSec ?? Math.floor(Date.now() / 1000)));
  return frames;
}

export const adbSyncProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'adb_binary_sync',
  name: 'Android ADB Binary SYNC Protocol',
  osiLayer: 7,
  spannedLayers: [4, 5, 6, 7],
  version: 'ADB SYNC v1',
  supportsEncode: true,
  declaredCapabilities: ['android_file_sync', 'android_device_inspect'],
  requiredPermissions: ['usb_adb_authorized', 'file_transfer_approved'],
  hardwareRequirementNote: 'Binary SYNC framing is native in UPF; physical transfer requires an ADB-authorized USB or TCP device.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 8) return null;
    const cmd = raw.subarray(0, 4).toString('ascii');
    if (!ADB_SYNC_COMMANDS.has(cmd)) return null;
    const argOrLen = raw.readUInt32LE(4);
    if (cmd !== 'DONE' && cmd !== 'OKAY' && raw.length !== 8 + argOrLen) return null;
    const payload = raw.subarray(8);
    return {
      identified: true,
      protocolId: 'adb_binary_sync',
      protocolName: 'Android ADB Binary SYNC Protocol',
      osiLayer: 7,
      spannedLayers: [4, 5, 6, 7],
      protocolVersion: 'ADB SYNC v1',
      confidence: 0.96,
      framingType: 'adb_sync_4cc_u32le',
      encoding: cmd === 'DATA' ? 'binary' : 'mixed',
      fields: {
        command: cmd,
        argOrLength: argOrLen,
        payloadUtf8Preview: cmd === 'DATA' ? undefined : payload.toString('utf8').slice(0, 256),
      },
      payloadBytesHex: payload.toString('hex'),
      inferredCapabilities: ['android_file_sync', 'android_device_inspect'],
      requiredPermissions: ['usb_adb_authorized'],
      hardwareRequirementNote: 'Requires authorized ADB transport (USB or TCP/5555).',
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const cmd = typeof msg.attributes.command === 'string' ? msg.attributes.command : 'STAT';
    const data = msg.payloadUtf8 ?? (msg.payloadHex ? Buffer.from(msg.payloadHex, 'hex') : msg.topicOrTarget);
    const numArg = typeof msg.attributes.mtimeSec === 'number' ? msg.attributes.mtimeSec : undefined;
    return buildAdbSyncFrame(cmd, data, numArg);
  },
};

// ============================================================================
// 2. Android Fastboot Protocol (getvar:, OKAY, FAIL, INFO, DATA, flash:, reboot)
// ============================================================================

const FASTBOOT_PREFIXES = ['OKAY', 'FAIL', 'INFO', 'DATA', 'getvar:', 'flash:', 'erase:', 'reboot', 'oem ', 'download:'];

export const fastbootProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'android_fastboot',
  name: 'Android Fastboot Bootloader Protocol',
  osiLayer: 7,
  spannedLayers: [2, 4, 7],
  version: 'Fastboot v1',
  supportsEncode: true,
  declaredCapabilities: ['bootloader_inspect', 'bootloader_flash_gated'],
  requiredPermissions: ['physical_target_lock', 'destructive_operator_approval'],
  hardwareRequirementNote: 'Fastboot framing is native in UPF; physical bootloader ops require USB Fastboot mode + strict target lock.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 4 || raw.length > 256) return null;
    const text = raw.toString('utf8');
    const matchedPrefix = FASTBOOT_PREFIXES.find((p) => text.startsWith(p));
    if (!matchedPrefix) return null;
    const isResponse = ['OKAY', 'FAIL', 'INFO', 'DATA'].includes(matchedPrefix);
    const body = isResponse ? text.slice(4) : text;
    return {
      identified: true,
      protocolId: 'android_fastboot',
      protocolName: 'Android Fastboot Bootloader Protocol',
      osiLayer: 7,
      spannedLayers: [2, 4, 7],
      protocolVersion: 'Fastboot v1',
      confidence: 0.94,
      framingType: 'fastboot_ascii_packet',
      encoding: 'text',
      fields: {
        direction: isResponse ? 'device_response' : 'host_command',
        prefix: matchedPrefix.trim(),
        argument: body.trim(),
      },
      payloadBytesHex: raw.toString('hex'),
      inferredCapabilities: ['bootloader_inspect'],
      requiredPermissions: ['physical_target_lock', 'destructive_operator_approval'],
      hardwareRequirementNote: 'Requires physical device in Fastboot bootloader mode.',
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const cmd = typeof msg.attributes.command === 'string' ? msg.attributes.command : msg.payloadUtf8 || 'getvar:product';
    return Buffer.from(cmd.slice(0, 64), 'utf8');
  },
};

// ============================================================================
// 3. Wake-on-LAN (AMD Magic Packet: 6x 0xFF + 16x MAC = 102 bytes) + Safe UDP Sender
// ============================================================================

export function normalizeMacAddress(mac: string): string {
  const clean = mac.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  if (clean.length !== 12) {
    throw new Error(`Invalid MAC address "${mac}": expected 12 hex digits.`);
  }
  return clean.match(/.{2}/g)!.join(':');
}

export function buildWakeOnLanMagicPacket(macAddress: string): Buffer {
  const normalized = normalizeMacAddress(macAddress);
  const macBytes = Buffer.from(normalized.replace(/:/g, ''), 'hex');
  const out = Buffer.alloc(102);
  out.fill(0xff, 0, 6);
  for (let i = 0; i < 16; i++) {
    macBytes.copy(out, 6 + i * 6);
  }
  return out;
}

export async function sendWakeOnLanPacket(params: {
  macAddress: string;
  targetAddress?: string;
  port?: number;
}): Promise<{ sent: boolean; mac: string; targetAddress: string; port: number; bytesSent: number }> {
  const mac = normalizeMacAddress(params.macAddress);
  const targetAddress = (params.targetAddress ?? '255.255.255.255').trim();
  const port = Math.max(1, Math.min(65535, Math.floor(params.port ?? 9)));

  // Security guard: strictly prohibit cloud metadata / link-local ranges
  if (targetAddress.startsWith('169.254.') || targetAddress.toLowerCase().startsWith('fe80:')) {
    throw new Error(`Wake-on-LAN target "${targetAddress}" blocked: link-local/metadata addresses are prohibited.`);
  }
  if (net.isIP(targetAddress) === 0) {
    throw new Error(`Wake-on-LAN targetAddress must be a valid IPv4/IPv6 address (got "${targetAddress}").`);
  }

  const packet = buildWakeOnLanMagicPacket(mac);
  await new Promise<void>((resolve, reject) => {
    const sock = dgram.createSocket(net.isIPv6(targetAddress) ? 'udp6' : 'udp4');
    sock.once('error', (err) => {
      try {
        sock.close();
      } catch {
        // ignore
      }
      reject(err);
    });
    sock.bind(0, () => {
      try {
        if (targetAddress.endsWith('.255') || targetAddress === '255.255.255.255') {
          sock.setBroadcast(true);
        }
      } catch {
        // ignore if OS disallows broadcast flag on specific interface
      }
      sock.send(packet, port, targetAddress, (err) => {
        try {
          sock.close();
        } catch {
          // ignore
        }
        if (err) reject(err);
        else resolve();
      });
    });
  });

  return { sent: true, mac, targetAddress, port, bytesSent: packet.length };
}

export const wakeOnLanProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'wake_on_lan',
  name: 'Wake-on-LAN Magic Packet (IEEE 802.3 / UDP)',
  osiLayer: 2,
  spannedLayers: [2, 3, 4],
  version: 'WoL Magic Packet',
  supportsEncode: true,
  declaredCapabilities: ['lan_power_wake'],
  requiredPermissions: ['network_wol_control'],
  hardwareRequirementNote: 'Magic Packet encoder/UDP sender active; physical wake requires NIC WoL enabled on target LAN.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length !== 102) return null;
    for (let i = 0; i < 6; i++) {
      if (raw[i] !== 0xff) return null;
    }
    const mac = raw.subarray(6, 12);
    for (let rep = 1; rep < 16; rep++) {
      if (!raw.subarray(6 + rep * 6, 12 + rep * 6).equals(mac)) return null;
    }
    const macStr = Array.from(mac)
      .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
      .join(':');
    return {
      identified: true,
      protocolId: 'wake_on_lan',
      protocolName: 'Wake-on-LAN Magic Packet (IEEE 802.3 / UDP)',
      osiLayer: 2,
      spannedLayers: [2, 3, 4],
      protocolVersion: 'WoL Magic Packet',
      confidence: 0.99,
      framingType: 'wol_102b_magic_packet',
      encoding: 'binary',
      checksumValid: true,
      fields: { targetMacAddress: macStr, repetitions: 16 },
      payloadBytesHex: raw.toString('hex'),
      inferredCapabilities: ['lan_power_wake'],
      requiredPermissions: ['network_wol_control'],
      hardwareRequirementNote: 'Target device NIC must support Magic Packet wake.',
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const mac =
      typeof msg.attributes.macAddress === 'string'
        ? msg.attributes.macAddress
        : msg.topicOrTarget;
    return buildWakeOnLanMagicPacket(mac);
  },
};

// ============================================================================
// 4. Apple USBMuxd Plist Framing (16-byte LE header + XML plist body)
// ============================================================================

export const appleUsbMuxdProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'apple_usbmuxd',
  name: 'Apple USBMuxd Binary/Plist Framing',
  osiLayer: 5,
  spannedLayers: [4, 5, 6, 7],
  version: 'USBMuxd v1 (Plist)',
  supportsEncode: true,
  declaredCapabilities: ['apple_usb_mux_inspect', 'apple_lockdown_pairing'],
  requiredPermissions: ['apple_device_trust_confirmed'],
  hardwareRequirementNote: 'USBMuxd wire framing is native in UPF; physical iOS pairing requires usbmuxd daemon + user Trust tap.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 24) return null;
    const totalLen = raw.readUInt32LE(0);
    const version = raw.readUInt32LE(4);
    const messageType = raw.readUInt32LE(8);
    const tag = raw.readUInt32LE(12);
    if (totalLen !== raw.length || version !== 1 || messageType !== 8) return null;
    const body = raw.subarray(16).toString('utf8');
    if (!body.includes('<plist') && !body.includes('<?xml')) return null;
    const messageMatch = body.match(/<key>MessageType<\/key>\s*<string>([^<]+)<\/string>/);
    return {
      identified: true,
      protocolId: 'apple_usbmuxd',
      protocolName: 'Apple USBMuxd Binary/Plist Framing',
      osiLayer: 5,
      spannedLayers: [4, 5, 6, 7],
      protocolVersion: 'USBMuxd v1 (Plist)',
      confidence: 0.97,
      framingType: 'usbmuxd_u32le_plist',
      encoding: 'mixed',
      fields: {
        totalLength: totalLen,
        protocolVersion: version,
        messageTypeCode: messageType,
        tag,
        plistMessageType: messageMatch?.[1] ?? 'unknown',
      },
      payloadBytesHex: raw.subarray(16).toString('hex'),
      inferredCapabilities: ['apple_usb_mux_inspect'],
      requiredPermissions: ['apple_device_trust_confirmed'],
      hardwareRequirementNote: 'Requires native usbmuxd host service + physical device trust confirmation.',
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const tag = typeof msg.attributes.tag === 'number' ? msg.attributes.tag >>> 0 : 1;
    const msgType = typeof msg.attributes.plistMessageType === 'string' ? msg.attributes.plistMessageType : 'ListDevices';
    const xml =
      msg.payloadUtf8 && msg.payloadUtf8.includes('<plist')
        ? msg.payloadUtf8
        : `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>MessageType</key><string>${msgType.replace(/[<>&]/g, '')}</string><key>ClientVersionString</key><string>SoSC-UPF</string></dict></plist>`;
    const body = Buffer.from(xml, 'utf8');
    const hdr = Buffer.alloc(16);
    hdr.writeUInt32LE(16 + body.length, 0);
    hdr.writeUInt32LE(1, 4);
    hdr.writeUInt32LE(8, 8);
    hdr.writeUInt32LE(tag, 12);
    return Buffer.concat([hdr, body]);
  },
};

// ============================================================================
// 5. Live Linux ARP Neighbor Inspection (Read-Only /proc/net/arp)
// ============================================================================

export interface ArpNeighborEntry {
  ipAddress: string;
  hwType: string;
  flags: string;
  macAddress: string;
  device: string;
  reachable: boolean;
}

export async function inspectHostArpTable(): Promise<{
  supported: boolean;
  source: string;
  inspectedAt: string;
  entries: ArpNeighborEntry[];
  note: string;
}> {
  const inspectedAt = new Date().toISOString();
  if (process.platform !== 'linux') {
    return {
      supported: false,
      source: 'os_unavailable',
      inspectedAt,
      entries: [],
      note: `Direct /proc/net/arp read is Linux-specific (current host: ${process.platform}).`,
    };
  }
  try {
    const raw = await fs.readFile('/proc/net/arp', 'utf8');
    const lines = raw.trim().split('\n').slice(1);
    const entries: ArpNeighborEntry[] = [];
    for (const line of lines) {
      const cols = line.trim().split(/\s+/);
      if (cols.length >= 6) {
        entries.push({
          ipAddress: cols[0]!,
          hwType: cols[1]!,
          flags: cols[2]!,
          macAddress: cols[3]!.toUpperCase(),
          device: cols[5]!,
          reachable: cols[2] !== '0x0' && cols[3] !== '00:00:00:00:00:00',
        });
      }
    }
    return {
      supported: true,
      source: '/proc/net/arp',
      inspectedAt,
      entries,
      note: `Read ${entries.length} live ARP neighbor record(s) from /proc/net/arp.`,
    };
  } catch (err) {
    return {
      supported: false,
      source: '/proc/net/arp',
      inspectedAt,
      entries: [],
      note: `Unable to read /proc/net/arp: ${(err as Error).message}`,
    };
  }
}

export function createDeviceConnectivityProtocolAdapters(): ProtocolReceiverAdapter[] {
  return [
    adbSyncProtocolAdapter,
    fastbootProtocolAdapter,
    wakeOnLanProtocolAdapter,
    appleUsbMuxdProtocolAdapter,
  ];
}
