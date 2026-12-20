import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import {
  DecodedProtocolFrame,
  OsiLayerNumber,
  ProtocolReceiverAdapter,
  UniversalNormalizedMessage,
} from './types.js';

// ============================================================================
// CHECKSUM & WIRE HELPERS
// ============================================================================

/** Genuine CRC-16/MODBUS (poly 0xA001, init 0xFFFF, reflected). */
export function computeModbusCrc16(buf: Buffer): number {
  let crc = 0xffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i]!;
    for (let b = 0; b < 8; b++) {
      if ((crc & 0x0001) !== 0) {
        crc = (crc >>> 1) ^ 0xa001;
      } else {
        crc >>>= 1;
      }
    }
  }
  return crc & 0xffff;
}

/** PROFIBUS FDL Frame Check Sequence (additive checksum modulo 256). */
export function computeProfibusFcs(buf: Buffer): number {
  let sum = 0;
  for (let i = 0; i < buf.length; i++) {
    sum = (sum + buf[i]!) & 0xff;
  }
  return sum;
}

/** HART Longitudinal Parity XOR-8 Checksum. */
export function computeHartXorChecksum(buf: Buffer): number {
  let x = 0;
  for (let i = 0; i < buf.length; i++) {
    x ^= buf[i]!;
  }
  return x & 0xff;
}

function formatMac(buf: Buffer, offset: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 6; i++) {
    parts.push(buf[offset + i]!.toString(16).padStart(2, '0').toUpperCase());
  }
  return parts.join(':');
}

function parseMac(mac: string, fallback: number[]): Buffer {
  const parts = mac
    .split(/[:-]/)
    .map((p) => parseInt(p, 16))
    .filter((n) => !Number.isNaN(n) && n >= 0 && n <= 255);
  return Buffer.from(parts.length === 6 ? parts : fallback);
}

// ============================================================================
// INDUSTRIAL PROTOCOL FAMILY METADATA & TIMING BOUNDARIES
// ============================================================================

export type IndustrialProtocolId =
  | 'serial_modbus_rtu'
  | 'modbus_tcp'
  | 'profinet_dcp_rt'
  | 'ethercat_ecat'
  | 'canopen_cia301'
  | 'profibus_dp'
  | 'opc_ua_binary'
  | 'hart_fieldcomm';

export type IndustrialTimingClass =
  | 'standard_request_response'
  | 'deterministic_fieldbus_polling'
  | 'soft_realtime_or_isochronous'
  | 'hard_realtime_deterministic';

export interface IndustrialProtocolDescriptor {
  protocolId: IndustrialProtocolId;
  name: string;
  standardSpec: string;
  osiLayer: OsiLayerNumber;
  spannedLayers: OsiLayerNumber[];
  supportedTransports: Array<'tcp' | 'udp' | 'serial_rs485' | 'raw_ethernet' | 'socketcan' | 'hart_fsk_modem'>;
  timingClass: IndustrialTimingClass;
  dedicatedHardwareRequiredForFullRealtime: boolean;
  liveSocketTransportActiveInNode: boolean;
  capabilities: string[];
  targetEquipment: string;
  honestHardwareBoundary: string;
}

export const INDUSTRIAL_PROTOCOL_FAMILY_CATALOG: IndustrialProtocolDescriptor[] = [
  {
    protocolId: 'serial_modbus_rtu',
    name: 'Modbus RTU (Serial RS-485 / RS-232)',
    standardSpec: 'Modbus Serial Line v1.02 / Application Protocol v1.1b3',
    osiLayer: 2,
    spannedLayers: [7, 2, 1],
    supportedTransports: ['serial_rs485'],
    timingClass: 'deterministic_fieldbus_polling',
    dedicatedHardwareRequiredForFullRealtime: false,
    liveSocketTransportActiveInNode: false,
    capabilities: ['cap.industrial.modbus_rtu', 'cap.industrial.plc_registers', 'cap.upf.serial.modbus'],
    targetEquipment: 'Serial-connected industrial PLCs, VFDs, power meters, and sensors',
    honestHardwareBoundary:
      'Full CRC-16/MODBUS binary codec and command builder active in software; physical RS-485/UART exchange requires a USB-RS485 serial interface or Web Serial port.',
  },
  {
    protocolId: 'modbus_tcp',
    name: 'Modbus TCP (MBAP over Ethernet TCP/IP)',
    standardSpec: 'Modbus Messaging on TCP/IP v1.0b (IEC 61158, Port 502)',
    osiLayer: 7,
    spannedLayers: [7, 4, 3, 2],
    supportedTransports: ['tcp'],
    timingClass: 'standard_request_response',
    dedicatedHardwareRequiredForFullRealtime: false,
    liveSocketTransportActiveInNode: true,
    capabilities: ['cap.industrial.modbus_tcp', 'cap.industrial.plc_registers'],
    targetEquipment: 'Ethernet-connected PLCs, remote I/O blocks, HMIs, and energy meters',
    honestHardwareBoundary:
      'Full MBAP binary codec, command builder, AND live Node.js TCP socket transport adapter active now.',
  },
  {
    protocolId: 'profinet_dcp_rt',
    name: 'PROFINET (DCP & Real-Time Class 1 Ethernet)',
    standardSpec: 'IEC 61158 / IEC 61784-2 (EtherType 0x8892)',
    osiLayer: 2,
    spannedLayers: [7, 2, 1],
    supportedTransports: ['raw_ethernet'],
    timingClass: 'soft_realtime_or_isochronous',
    dedicatedHardwareRequiredForFullRealtime: true,
    liveSocketTransportActiveInNode: false,
    capabilities: ['cap.industrial.profinet', 'cap.industrial.profinet_dcp', 'cap.industrial.cyclic_io'],
    targetEquipment: 'Siemens, Phoenix Contact, and IEC 61158 PROFINET automation networks',
    honestHardwareBoundary:
      'Full EtherType 0x8892 DCP (Identify/Get/Set/Hello + TLV blocks) and RT Class 1 binary codec active in software. Live Layer-2 DCP requires CAP_NET_RAW Ethernet access; deterministic RT/IRT cyclic control (<1ms jitter) requires native NIC hardware timestamping or a dedicated PROFINET controller interface.',
  },
  {
    protocolId: 'ethercat_ecat',
    name: 'EtherCAT (Real-Time Industrial Ethernet)',
    standardSpec: 'IEC 61158 Type 12 / ETG.1000 (EtherType 0x88A4 / UDP 34980)',
    osiLayer: 2,
    spannedLayers: [7, 2, 1],
    supportedTransports: ['raw_ethernet', 'udp'],
    timingClass: 'hard_realtime_deterministic',
    dedicatedHardwareRequiredForFullRealtime: true,
    liveSocketTransportActiveInNode: true,
    capabilities: ['cap.industrial.ethercat', 'cap.industrial.motion_control'],
    targetEquipment: 'Beckhoff, KEB, Omron, Yaskawa, and high-speed servo/motion control systems',
    honestHardwareBoundary:
      'Full EtherCAT 0x88A4 frame & chained datagram (APRD/FPRD/BRD/LRW + WKC) binary codec and UDP-encapsulated transport (port 34980) active. Hard real-time distributed-clock cycles (<1ms) require a real-time kernel (PREEMPT_RT/RTOS) and dedicated Ethernet MAC/NIC with zero-copy raw socket or IgH EtherCAT master driver.',
  },
  {
    protocolId: 'canopen_cia301',
    name: 'CANopen (CiA 301 over ISO 11898 CAN)',
    standardSpec: 'CiA 301 v4.2.0 / EN 50325-4',
    osiLayer: 7,
    spannedLayers: [7, 2, 1],
    supportedTransports: ['socketcan'],
    timingClass: 'deterministic_fieldbus_polling',
    dedicatedHardwareRequiredForFullRealtime: false,
    liveSocketTransportActiveInNode: false,
    capabilities: ['cap.industrial.canopen', 'cap.industrial.sdo_object_dictionary', 'cap.industrial.nmt_control'],
    targetEquipment: 'Embedded motor drives, hydraulics, robotics joints, and mobile machinery',
    honestHardwareBoundary:
      'Full CiA 301 SDO (Expedited Read/Write/Abort), NMT, PDO, SYNC, EMCY, and Heartbeat binary codec active in software; physical bus transmission requires a USB-CAN transceiver and Linux SocketCAN interface.',
  },
  {
    protocolId: 'profibus_dp',
    name: 'PROFIBUS DP (FDL SD1–SD4 Fieldbus)',
    standardSpec: 'IEC 61158 Type 3 / EN 50170',
    osiLayer: 2,
    spannedLayers: [7, 2, 1],
    supportedTransports: ['serial_rs485'],
    timingClass: 'deterministic_fieldbus_polling',
    dedicatedHardwareRequiredForFullRealtime: true,
    liveSocketTransportActiveInNode: false,
    capabilities: ['cap.industrial.profibus_dp', 'cap.industrial.fieldbus_diag'],
    targetEquipment: 'Legacy & brownfield industrial PLCs, distributed I/O, and field actuators',
    honestHardwareBoundary:
      'Full FDL SD1/SD2/SD3/SD4 frame parser, DSAP/SSAP decoder, and modulo-256 FCS verifier active in software; physical high-speed RS-485 bus access (up to 12 Mbps) requires a dedicated PROFIBUS DP master ASIC or USB-PROFIBUS interface.',
  },
  {
    protocolId: 'opc_ua_binary',
    name: 'OPC UA Binary Protocol (opc.tcp://)',
    standardSpec: 'IEC 62541-6 OPC Unified Architecture Binary Transport',
    osiLayer: 7,
    spannedLayers: [7, 6, 5, 4],
    supportedTransports: ['tcp'],
    timingClass: 'standard_request_response',
    dedicatedHardwareRequiredForFullRealtime: false,
    liveSocketTransportActiveInNode: true,
    capabilities: ['cap.industrial.opc_ua', 'cap.industrial.structured_information_model'],
    targetEquipment: 'Modern PLCs, SCADA servers, robotics controllers, and industrial edge gateways',
    honestHardwareBoundary:
      'Full IEC 62541-6 HEL/ACK/ERR/OPN/CLO/MSG binary codec, builder, AND live TCP HEL/ACK handshake transport adapter active now. Full X.509 Basic256Sha256 encrypted SecureChannel session negotiation requires deployed OPC UA application certificates.',
  },
  {
    protocolId: 'hart_fieldcomm',
    name: 'HART (FieldComm Smart Instrumentation Protocol)',
    standardSpec: 'IEC 61158 / FieldComm Group HCF_SPEC-081',
    osiLayer: 2,
    spannedLayers: [7, 2, 1],
    supportedTransports: ['hart_fsk_modem', 'serial_rs485', 'udp'],
    timingClass: 'standard_request_response',
    dedicatedHardwareRequiredForFullRealtime: false,
    liveSocketTransportActiveInNode: true,
    capabilities: ['cap.industrial.hart', 'cap.industrial.process_instrumentation'],
    targetEquipment: 'Smart pressure, flow, level, and temperature transmitters (4–20 mA loops)',
    honestHardwareBoundary:
      'Full Short/Long-address HART binary codec (Commands 0/1/2/3/48, IEEE-754 PV float32, engineering units, XOR-8 parity) and HART-IP UDP transport active; physical 4–20 mA Bell 202 FSK modulation requires a USB/Serial HART modem.',
  },
];

// ============================================================================
// SHARED MODBUS PDU PARSER / BUILDER (USED BY BOTH MODBUS RTU & MODBUS TCP)
// ============================================================================

const MODBUS_FUNCTION_NAMES: Record<number, string> = {
  1: 'Read Coils',
  2: 'Read Discrete Inputs',
  3: 'Read Holding Registers',
  4: 'Read Input Registers',
  5: 'Write Single Coil',
  6: 'Write Single Register',
  15: 'Write Multiple Coils',
  16: 'Write Multiple Registers',
};

const MODBUS_EXCEPTION_NAMES: Record<number, string> = {
  1: 'Illegal Function',
  2: 'Illegal Data Address',
  3: 'Illegal Data Value',
  4: 'Server Device Failure',
  5: 'Acknowledge',
  6: 'Server Device Busy',
};

function decodeModbusPdu(funcCode: number, data: Buffer): Record<string, unknown> | null {
  const isException = (funcCode & 0x80) !== 0;
  const baseFunc = funcCode & 0x7f;
  if (!MODBUS_FUNCTION_NAMES[baseFunc]) return null;

  if (isException) {
    if (data.length !== 1) return null;
    const exCode = data[0]!;
    return {
      isException: true,
      functionCode: baseFunc,
      functionName: MODBUS_FUNCTION_NAMES[baseFunc],
      exceptionCode: exCode,
      exceptionName: MODBUS_EXCEPTION_NAMES[exCode] ?? `Exception 0x${exCode.toString(16)}`,
    };
  }

  const out: Record<string, unknown> = {
    isException: false,
    functionCode: funcCode,
    functionName: MODBUS_FUNCTION_NAMES[funcCode],
  };

  if ((funcCode === 3 || funcCode === 4) && data.length === 4) {
    out.pduRole = 'request';
    out.startRegister = data.readUInt16BE(0);
    out.registerCount = data.readUInt16BE(2);
  } else if ((funcCode === 3 || funcCode === 4) && data.length >= 3 && data[0] === data.length - 1 && data[0]! % 2 === 0) {
    out.pduRole = 'response';
    const byteCount = data[0]!;
    const registers: number[] = [];
    for (let i = 1; i < 1 + byteCount; i += 2) {
      registers.push(data.readUInt16BE(i));
    }
    out.byteCount = byteCount;
    out.registers = registers;
  } else if ((funcCode === 1 || funcCode === 2) && data.length === 4) {
    out.pduRole = 'request';
    out.startAddress = data.readUInt16BE(0);
    out.quantity = data.readUInt16BE(2);
  } else if ((funcCode === 1 || funcCode === 2) && data.length >= 2 && data[0] === data.length - 1) {
    out.pduRole = 'response';
    out.byteCount = data[0]!;
    out.coilBytesHex = data.subarray(1).toString('hex').toUpperCase();
  } else if (funcCode === 5 && data.length === 4) {
    out.coilAddress = data.readUInt16BE(0);
    out.coilValue = data.readUInt16BE(2) === 0xff00;
  } else if (funcCode === 6 && data.length === 4) {
    out.registerAddress = data.readUInt16BE(0);
    out.registerValue = data.readUInt16BE(2);
  } else if (funcCode === 16 && data.length >= 5) {
    const startReg = data.readUInt16BE(0);
    const qty = data.readUInt16BE(2);
    if (data.length === 4) {
      out.pduRole = 'response';
      out.startRegister = startReg;
      out.registerCount = qty;
    } else {
      const byteCount = data[4]!;
      if (data.length !== 5 + byteCount || byteCount !== qty * 2) return null;
      const values: number[] = [];
      for (let i = 5; i < data.length; i += 2) {
        values.push(data.readUInt16BE(i));
      }
      out.pduRole = 'request';
      out.startRegister = startReg;
      out.registerCount = qty;
      out.registers = values;
    }
  } else if ((funcCode === 15 || funcCode === 16) && data.length === 4) {
    out.pduRole = 'response';
    out.startAddress = data.readUInt16BE(0);
    out.quantity = data.readUInt16BE(2);
  } else {
    out.dataHex = data.toString('hex').toUpperCase();
  }

  return out;
}

function encodeModbusPduFromUniversal(msg: UniversalNormalizedMessage): Buffer {
  const attrs = msg.attributes;
  const fc = Number(attrs.functionCode ?? 6);
  if (fc === 3 || fc === 4) {
    const startReg = Math.max(0, Math.min(65535, Number(attrs.startRegister ?? attrs.registerAddress ?? 0)));
    const count = Math.max(1, Math.min(125, Number(attrs.registerCount ?? 2)));
    const pdu = Buffer.alloc(5);
    pdu[0] = fc;
    pdu.writeUInt16BE(startReg, 1);
    pdu.writeUInt16BE(count, 3);
    return pdu;
  }
  if (fc === 16 && Array.isArray(attrs.registers) && attrs.registers.length > 0) {
    const startReg = Math.max(0, Math.min(65535, Number(attrs.startRegister ?? attrs.registerAddress ?? 0)));
    const regs = attrs.registers.slice(0, 60).map((n) => Math.max(0, Math.min(65535, Number(n) || 0)));
    const pdu = Buffer.alloc(6 + regs.length * 2);
    pdu[0] = 16;
    pdu.writeUInt16BE(startReg, 1);
    pdu.writeUInt16BE(regs.length, 3);
    pdu[5] = regs.length * 2;
    regs.forEach((r, idx) => pdu.writeUInt16BE(r, 6 + idx * 2));
    return pdu;
  }
  const regAddr = Math.max(0, Math.min(65535, Number(attrs.registerAddress ?? attrs.startRegister ?? 0)));
  const regVal = Math.max(
    0,
    Math.min(
      65535,
      Number(
        attrs.registerValue ??
          attrs.primaryVariable ??
          (Array.isArray(attrs.registers) ? attrs.registers[0] : undefined) ??
          attrs.value ??
          1
      )
    )
  );
  const pdu = Buffer.alloc(5);
  pdu[0] = 6;
  pdu.writeUInt16BE(regAddr, 1);
  pdu.writeUInt16BE(Math.round(regVal), 3);
  return pdu;
}

// ============================================================================
// 1. MODBUS RTU (SERIAL RS-485 / RS-232)
// ============================================================================

export const modbusRtuIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'serial_modbus_rtu',
  name: 'Modbus RTU Binary Frame (RS-485 / CRC-16 Verified)',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: 'RTU-1.1b3',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.modbus_rtu', 'cap.upf.serial.modbus', 'cap.industrial.plc_registers'],
  requiredPermissions: ['hardware:serial', 'industrial:fieldbus'],
  hardwareRequirementNote:
    'Software Modbus RTU CRC-16 codec active; live RS-485/UART link requires USB-RS485 adapter or Web Serial.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 5 || raw.length > 256) return null;
    const slaveAddr = raw[0]!;
    const funcCode = raw[1]!;
    if (slaveAddr > 247) return null;

    const expectedCrc = computeModbusCrc16(raw.subarray(0, raw.length - 2));
    const frameCrc = raw.readUInt16LE(raw.length - 2);
    if (expectedCrc !== frameCrc) return null;

    const data = raw.subarray(2, raw.length - 2);
    const pduFields = decodeModbusPdu(funcCode, data);
    if (!pduFields) return null;

    return {
      identified: true,
      protocolId: 'serial_modbus_rtu',
      protocolName: 'Modbus RTU Binary Frame (RS-485 / CRC-16 Verified)',
      osiLayer: 2,
      spannedLayers: [7, 2, 1],
      protocolVersion: 'RTU-1.1b3',
      confidence: 0.99,
      framingType: 'modbus_rtu_crc16',
      encoding: 'binary',
      checksumValid: true,
      fields: {
        slaveAddress: slaveAddr,
        ...pduFields,
        crc16Hex: `0x${frameCrc.toString(16).padStart(4, '0').toUpperCase()}`,
      },
      payloadBytesHex: data.toString('hex'),
      inferredCapabilities: ['cap.industrial.modbus_rtu', 'cap.upf.serial.modbus', 'cap.industrial.plc_registers'],
      requiredPermissions: ['hardware:serial', 'industrial:fieldbus'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const slave = Math.max(1, Math.min(247, Number(msg.attributes.slaveAddress ?? msg.attributes.unitId ?? 1)));
    const pdu = encodeModbusPduFromUniversal(msg);
    const body = Buffer.concat([Buffer.from([slave]), pdu]);
    const crc = computeModbusCrc16(body);
    const crcBuf = Buffer.alloc(2);
    crcBuf.writeUInt16LE(crc, 0);
    return Buffer.concat([body, crcBuf]);
  },
};

// ============================================================================
// 2. MODBUS TCP (MBAP HEADER + MODBUS PDU OVER ETHERNET TCP PORT 502)
// ============================================================================

export const modbusTcpIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'modbus_tcp',
  name: 'Modbus TCP (MBAP IEC 61158 Ethernet)',
  osiLayer: 7,
  spannedLayers: [7, 4, 3, 2],
  version: 'TCP-1.0b',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.modbus_tcp', 'cap.industrial.plc_registers'],
  requiredPermissions: ['network:tcp', 'industrial:plc'],
  hardwareRequirementNote: 'Full MBAP binary codec AND live TCP socket adapter (port 502) active in Node runtime.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 9 || raw.length > 260) return null;
    const transactionId = raw.readUInt16BE(0);
    const protocolId = raw.readUInt16BE(2);
    const mbapLength = raw.readUInt16BE(4);
    if (protocolId !== 0x0000) return null;
    if (mbapLength < 3 || 6 + mbapLength !== raw.length) return null;

    const unitId = raw[6]!;
    const funcCode = raw[7]!;
    const data = raw.subarray(8);
    const pduFields = decodeModbusPdu(funcCode, data);
    if (!pduFields) return null;

    return {
      identified: true,
      protocolId: 'modbus_tcp',
      protocolName: 'Modbus TCP (MBAP IEC 61158 Ethernet)',
      osiLayer: 7,
      spannedLayers: [7, 4, 3, 2],
      protocolVersion: 'TCP-1.0b',
      confidence: 0.99,
      framingType: 'modbus_tcp_mbap',
      encoding: 'binary',
      checksumValid: true,
      fields: {
        transactionId,
        protocolId,
        mbapLength,
        unitId,
        ...pduFields,
      },
      payloadBytesHex: data.toString('hex'),
      inferredCapabilities: ['cap.industrial.modbus_tcp', 'cap.industrial.plc_registers'],
      requiredPermissions: ['network:tcp', 'industrial:plc'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const txId = Math.max(0, Math.min(65535, Number(msg.attributes.transactionId ?? 1)));
    const unitId = Math.max(0, Math.min(255, Number(msg.attributes.unitId ?? msg.attributes.slaveAddress ?? 1)));
    const pdu = encodeModbusPduFromUniversal(msg);
    const mbap = Buffer.alloc(7);
    mbap.writeUInt16BE(txId, 0);
    mbap.writeUInt16BE(0x0000, 2); // Modbus protocol ID
    mbap.writeUInt16BE(1 + pdu.length, 4);
    mbap[6] = unitId;
    return Buffer.concat([mbap, pdu]);
  },
};

// ============================================================================
// 3. PROFINET (DCP & REAL-TIME CLASS 1 — ETHERTYPE 0x8892)
// ============================================================================

const PROFINET_DCP_SERVICES: Record<number, string> = {
  3: 'Get',
  4: 'Set',
  5: 'Identify',
  6: 'Hello',
};

export const profinetIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'profinet_dcp_rt',
  name: 'PROFINET (DCP & Real-Time Ethernet 0x8892)',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: 'IEC-61158-PN',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.profinet', 'cap.industrial.profinet_dcp', 'cap.industrial.cyclic_io'],
  requiredPermissions: ['network:raw_ethernet', 'industrial:profinet'],
  hardwareRequirementNote:
    'Software PROFINET 0x8892 DCP/RT codec active; live Layer-2 DCP needs CAP_NET_RAW, and deterministic RT/IRT cyclic control requires dedicated NIC hardware/controller support.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    let payloadOffset = -1;
    let dstMac: string | undefined;
    let srcMac: string | undefined;
    let vlanId: number | undefined;

    // Mode A: Full Ethernet II frame (with optional 802.1Q VLAN tag) carrying EtherType 0x8892
    if (raw.length >= 20) {
      let etherTypeOffset = 12;
      let etherType = raw.readUInt16BE(etherTypeOffset);
      if (etherType === 0x8100 && raw.length >= 24) {
        vlanId = raw.readUInt16BE(14) & 0x0fff;
        etherTypeOffset = 16;
        etherType = raw.readUInt16BE(etherTypeOffset);
      }
      if (etherType === 0x8892) {
        dstMac = formatMac(raw, 0);
        srcMac = formatMac(raw, 6);
        payloadOffset = etherTypeOffset + 2;
      }
    }

    // Mode B: Direct PROFINET PDU envelope prefixed with ASCII 'PNRT' (4 bytes)
    if (payloadOffset < 0 && raw.length >= 10 && raw.subarray(0, 4).toString('ascii') === 'PNRT') {
      payloadOffset = 4;
    }
    if (payloadOffset < 0 || raw.length < payloadOffset + 6) return null;

    const frameId = raw.readUInt16BE(payloadOffset);
    const fields: Record<string, unknown> = {
      etherType: '0x8892',
      frameIdHex: `0x${frameId.toString(16).padStart(4, '0').toUpperCase()}`,
      ...(dstMac ? { dstMac } : {}),
      ...(srcMac ? { srcMac } : {}),
      ...(vlanId !== undefined ? { vlanId } : {}),
    };

    // PROFINET DCP FrameIDs: 0xFEFD (Hello), 0xFEFE (Identify Req), 0xFEFF (Identify Res), 0xFC01 (Get/Set)
    const isDcp = frameId === 0xfefd || frameId === 0xfefe || frameId === 0xfeff || frameId === 0xfc01;
    if (isDcp) {
      if (raw.length < payloadOffset + 12) return null;
      const serviceId = raw[payloadOffset + 2]!;
      const serviceType = raw[payloadOffset + 3]!;
      const xid = raw.readUInt32BE(payloadOffset + 4);
      const responseDelay = raw.readUInt16BE(payloadOffset + 8);
      const dcpDataLength = raw.readUInt16BE(payloadOffset + 10);
      const blocksStart = payloadOffset + 12;
      if (blocksStart + dcpDataLength > raw.length) return null;

      const blocks: Array<{ option: number; suboption: number; label: string; valueUtf8?: string; valueHex: string }> = [];
      let cursor = blocksStart;
      const blocksEnd = blocksStart + dcpDataLength;
      while (cursor + 4 <= blocksEnd && blocks.length < 16) {
        const option = raw[cursor]!;
        const suboption = raw[cursor + 1]!;
        const blockLen = raw.readUInt16BE(cursor + 2);
        cursor += 4;
        if (cursor + blockLen > blocksEnd) break;
        const val = raw.subarray(cursor, cursor + blockLen);
        let label = `Option 0x${option.toString(16)}/0x${suboption.toString(16)}`;
        let valueUtf8: string | undefined;
        if (option === 0x02 && suboption === 0x02) {
          label = 'NameOfStation';
          // Response blocks prepend 2-byte BlockInfo (0x0000); request blocks carry ASCII directly
          const nameBuf = serviceType === 1 && val.length > 2 ? val.subarray(2) : val;
          valueUtf8 = nameBuf.toString('utf8');
        } else if (option === 0x02 && suboption === 0x03) {
          label = 'DeviceID';
        } else if (option === 0x01 && suboption === 0x02) {
          label = 'IPParameter';
        } else if (option === 0xff && suboption === 0xff) {
          label = 'AllSelector';
        }
        blocks.push({ option, suboption, label, valueUtf8, valueHex: val.toString('hex').toUpperCase() });
        cursor += blockLen + (blockLen % 2 === 1 ? 1 : 0); // 16-bit padding per PROFINET DCP spec
      }

      fields.profinetChannel = 'DCP';
      fields.serviceId = serviceId;
      fields.serviceName = PROFINET_DCP_SERVICES[serviceId] ?? `Service_${serviceId}`;
      fields.serviceType = serviceType === 0 ? 'Request' : serviceType === 1 ? 'ResponseSuccess' : `Type_${serviceType}`;
      fields.xidHex = `0x${xid.toString(16).padStart(8, '0').toUpperCase()}`;
      fields.responseDelay = responseDelay;
      fields.dcpDataLength = dcpDataLength;
      fields.dcpBlocks = blocks;

      return {
        identified: true,
        protocolId: 'profinet_dcp_rt',
        protocolName: 'PROFINET (DCP & Real-Time Ethernet 0x8892)',
        osiLayer: 2,
        spannedLayers: [7, 2, 1],
        protocolVersion: 'IEC-61158-PN',
        confidence: 0.99,
        framingType: 'profinet_dcp_0x8892',
        encoding: 'binary',
        fields,
        payloadBytesHex: raw.subarray(blocksStart, blocksEnd).toString('hex'),
        inferredCapabilities: ['cap.industrial.profinet', 'cap.industrial.profinet_dcp'],
        requiredPermissions: ['network:raw_ethernet', 'industrial:profinet'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    }

    // PROFINET Cyclic RT Class 1 (FrameID 0x8000..0xFBFF) or IRT (0x0100..0x0FFF)
    if ((frameId >= 0x8000 && frameId <= 0xfbff) || (frameId >= 0x0100 && frameId <= 0x0fff)) {
      if (raw.length < payloadOffset + 6) return null;
      const ioData = raw.subarray(payloadOffset + 2, raw.length - 4);
      const cycleCounter = raw.readUInt16BE(raw.length - 4);
      const dataStatus = raw[raw.length - 2]!;
      const transferStatus = raw[raw.length - 1]!;
      fields.profinetChannel = frameId <= 0x0fff ? 'IRT_Cyclic_IO' : 'RT_Class1_Cyclic_IO';
      fields.cycleCounter = cycleCounter;
      fields.dataStatusHex = `0x${dataStatus.toString(16).padStart(2, '0').toUpperCase()}`;
      fields.dataValid = (dataStatus & 0x04) !== 0;
      fields.providerRun = (dataStatus & 0x10) !== 0;
      fields.transferStatus = transferStatus;
      fields.ioPayloadHex = ioData.toString('hex').toUpperCase();

      return {
        identified: true,
        protocolId: 'profinet_dcp_rt',
        protocolName: 'PROFINET (DCP & Real-Time Ethernet 0x8892)',
        osiLayer: 2,
        spannedLayers: [7, 2, 1],
        protocolVersion: 'IEC-61158-PN',
        confidence: 0.98,
        framingType: 'profinet_rt_cyclic_0x8892',
        encoding: 'binary',
        fields,
        payloadBytesHex: ioData.toString('hex'),
        inferredCapabilities: ['cap.industrial.profinet', 'cap.industrial.cyclic_io'],
        requiredPermissions: ['network:raw_ethernet', 'industrial:profinet'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    }

    return null;
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const mode = String(msg.attributes.profinetChannel ?? 'DCP');
    const dst = parseMac(String(msg.attributes.dstMac ?? '01:0E:CF:00:00:00'), [0x01, 0x0e, 0xcf, 0x00, 0x00, 0x00]);
    const src = parseMac(String(msg.attributes.srcMac ?? '02:53:4F:53:43:01'), [0x02, 0x53, 0x4f, 0x53, 0x43, 0x01]);
    const ethType = Buffer.from([0x88, 0x92]);

    if (mode === 'RT_Class1_Cyclic_IO') {
      const frameIdBuf = Buffer.alloc(2);
      frameIdBuf.writeUInt16BE(Number(msg.attributes.frameId ?? 0x8001), 0);
      const ioBuf = Buffer.from(
        String(msg.attributes.ioPayloadHex ?? Buffer.from(msg.action.slice(0, 16), 'utf8').toString('hex')),
        'hex'
      );
      const trailer = Buffer.alloc(4);
      trailer.writeUInt16BE(Number(msg.attributes.cycleCounter ?? 1) & 0xffff, 0);
      trailer[2] = 0x35; // Valid + Run + Primary + OK
      trailer[3] = 0x00;
      return Buffer.concat([dst, src, ethType, frameIdBuf, ioBuf, trailer]);
    }

    // Default: PROFINET DCP Identify Request carrying Station Name or AllSelector
    const stationName = String(msg.attributes.stationName ?? msg.topicOrTarget ?? 'sosc-plc-01')
      .replace(/[^a-zA-Z0-9._-]/g, '-')
      .slice(0, 32);
    const nameBytes = Buffer.from(stationName, 'utf8');
    const pad = nameBytes.length % 2 === 1 ? Buffer.from([0x00]) : Buffer.alloc(0);
    const blockHdr = Buffer.alloc(4);
    blockHdr[0] = 0x02; // Device Properties
    blockHdr[1] = 0x02; // NameOfStation
    blockHdr.writeUInt16BE(nameBytes.length, 2);
    const dcpBlocks = Buffer.concat([blockHdr, nameBytes, pad]);

    const dcpHdr = Buffer.alloc(12);
    dcpHdr.writeUInt16BE(0xfefe, 0); // FrameID: DCP Identify Multicast Request
    dcpHdr[2] = 0x05; // ServiceID: Identify
    dcpHdr[3] = 0x00; // ServiceType: Request
    dcpHdr.writeUInt32BE(Number(msg.attributes.xid ?? 0x00000001) >>> 0, 4);
    dcpHdr.writeUInt16BE(1, 8); // ResponseDelay
    dcpHdr.writeUInt16BE(dcpBlocks.length, 10);
    return Buffer.concat([dst, src, ethType, dcpHdr, dcpBlocks]);
  },
};

// ============================================================================
// 4. ETHERCAT (IEC 61158 TYPE 12 — ETHERTYPE 0x88A4 + CHAINED DATAGRAMS)
// ============================================================================

const ETHERCAT_COMMANDS: Record<number, string> = {
  1: 'APRD',
  2: 'APWR',
  3: 'APRW',
  4: 'FPRD',
  5: 'FPWR',
  6: 'FPRW',
  7: 'BRD',
  8: 'BWR',
  9: 'BRW',
  10: 'LRD',
  11: 'LWR',
  12: 'LRW',
  13: 'ARMW',
  14: 'FRMW',
};

export const ethercatIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'ethercat_ecat',
  name: 'EtherCAT Real-Time Datagram Frame (0x88A4)',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: 'ETG.1000',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.ethercat', 'cap.industrial.motion_control'],
  requiredPermissions: ['network:raw_ethernet', 'industrial:ethercat'],
  hardwareRequirementNote:
    'Software EtherCAT 0x88A4 codec & UDP 34980 adapter active; hard real-time (<1ms distributed-clock) control requires PREEMPT_RT/RTOS + dedicated Ethernet NIC.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    let ecatOffset = -1;
    let dstMac: string | undefined;
    let srcMac: string | undefined;
    let encapsulation: 'ethernet_0x88a4' | 'udp_or_raw_ecat' = 'udp_or_raw_ecat';

    // Mode A: Ethernet II frame carrying EtherType 0x88A4
    if (raw.length >= 28 && raw.readUInt16BE(12) === 0x88a4) {
      dstMac = formatMac(raw, 0);
      srcMac = formatMac(raw, 6);
      ecatOffset = 14;
      encapsulation = 'ethernet_0x88a4';
    } else if (raw.length >= 18 && raw.subarray(0, 4).toString('ascii') === 'ECAT') {
      // Mode B: Direct tagged EtherCAT PDU envelope
      ecatOffset = 4;
    } else if (raw.length >= 14) {
      // Mode C: Direct UDP-encapsulated EtherCAT header (2 bytes LE: length[10:0] | rsv[11]=0 | type[15:12]=1)
      const hdr = raw.readUInt16LE(0);
      const type = (hdr >> 12) & 0x0f;
      const rsv = (hdr >> 11) & 0x01;
      const len = hdr & 0x07ff;
      if (type === 0x1 && rsv === 0 && len >= 12 && 2 + len === raw.length) {
        ecatOffset = 0;
      }
    }

    if (ecatOffset < 0 || raw.length < ecatOffset + 14) return null;

    const ecatHdr = raw.readUInt16LE(ecatOffset);
    const ecatType = (ecatHdr >> 12) & 0x0f;
    const ecatLength = ecatHdr & 0x07ff;
    if (ecatType !== 0x1 || ecatLength < 12 || ecatOffset + 2 + ecatLength > raw.length) return null;

    const datagrams: Array<{
      cmdCode: number;
      cmdName: string;
      index: number;
      addressHex: string;
      adp?: number;
      ado?: number;
      dataLength: number;
      circulating: boolean;
      moreFollows: boolean;
      irq: number;
      dataHex: string;
      workingCounter: number;
    }> = [];

    let cursor = ecatOffset + 2;
    const end = ecatOffset + 2 + ecatLength;
    while (cursor + 12 <= end && datagrams.length < 16) {
      const cmdCode = raw[cursor]!;
      const cmdName = ETHERCAT_COMMANDS[cmdCode];
      if (!cmdName) return null;
      const index = raw[cursor + 1]!;
      const address32 = raw.readUInt32LE(cursor + 2);
      const lenFlags = raw.readUInt16LE(cursor + 6);
      const dataLength = lenFlags & 0x07ff;
      const circulating = ((lenFlags >> 14) & 0x01) === 1;
      const moreFollows = ((lenFlags >> 15) & 0x01) === 1;
      const irq = raw.readUInt16LE(cursor + 8);
      const dataStart = cursor + 10;
      const wkcOffset = dataStart + dataLength;
      if (wkcOffset + 2 > end) return null;

      const dataBuf = raw.subarray(dataStart, wkcOffset);
      const workingCounter = raw.readUInt16LE(wkcOffset);
      const isLogical = cmdCode === 10 || cmdCode === 11 || cmdCode === 12;

      datagrams.push({
        cmdCode,
        cmdName,
        index,
        addressHex: `0x${address32.toString(16).padStart(8, '0').toUpperCase()}`,
        ...(isLogical ? {} : { adp: raw.readUInt16LE(cursor + 2), ado: raw.readUInt16LE(cursor + 4) }),
        dataLength,
        circulating,
        moreFollows,
        irq,
        dataHex: dataBuf.toString('hex').toUpperCase(),
        workingCounter,
      });

      cursor = wkcOffset + 2;
      if (!moreFollows) break;
    }

    if (datagrams.length === 0) return null;

    return {
      identified: true,
      protocolId: 'ethercat_ecat',
      protocolName: 'EtherCAT Real-Time Datagram Frame (0x88A4)',
      osiLayer: 2,
      spannedLayers: [7, 2, 1],
      protocolVersion: 'ETG.1000',
      confidence: encapsulation === 'ethernet_0x88a4' ? 0.99 : 0.96,
      framingType: 'ethercat_0x88a4_datagrams',
      encoding: 'binary',
      fields: {
        etherType: '0x88A4',
        encapsulation,
        ...(dstMac ? { dstMac } : {}),
        ...(srcMac ? { srcMac } : {}),
        ecatFrameLength: ecatLength,
        datagramCount: datagrams.length,
        primaryCommand: datagrams[0]!.cmdName,
        workingCounterTotal: datagrams.reduce((acc, d) => acc + d.workingCounter, 0),
        datagrams,
      },
      payloadBytesHex: datagrams[0]!.dataHex.toLowerCase(),
      inferredCapabilities: ['cap.industrial.ethercat', 'cap.industrial.motion_control'],
      requiredPermissions: ['network:raw_ethernet', 'industrial:ethercat'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const cmdCode = Math.max(1, Math.min(14, Number(msg.attributes.cmdCode ?? 7))); // Default BRD (7)
    const index = Number(msg.attributes.index ?? 1) & 0xff;
    const adp = Number(msg.attributes.adp ?? 0x0000) & 0xffff;
    const ado = Number(msg.attributes.ado ?? 0x0130) & 0xffff; // AL Status register default
    const dataBuf = msg.attributes.dataHex
      ? Buffer.from(String(msg.attributes.dataHex).replace(/\s+/g, ''), 'hex').subarray(0, 64)
      : Buffer.from([0x00, 0x00]);
    const wkc = Number(msg.attributes.workingCounter ?? 0) & 0xffff;

    const dgramBuf = Buffer.alloc(12 + dataBuf.length);
    dgramBuf[0] = cmdCode;
    dgramBuf[1] = index;
    dgramBuf.writeUInt16LE(adp, 2);
    dgramBuf.writeUInt16LE(ado, 4);
    dgramBuf.writeUInt16LE(dataBuf.length & 0x07ff, 6);
    dgramBuf.writeUInt16LE(0, 8); // IRQ
    dataBuf.copy(dgramBuf, 10);
    dgramBuf.writeUInt16LE(wkc, 10 + dataBuf.length);

    const ecatHdr = Buffer.alloc(2);
    ecatHdr.writeUInt16LE((0x1 << 12) | (dgramBuf.length & 0x07ff), 0);

    if (msg.attributes.udpEncapsulated === true) {
      return Buffer.concat([ecatHdr, dgramBuf]);
    }

    const dst = parseMac(String(msg.attributes.dstMac ?? 'FF:FF:FF:FF:FF:FF'), [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    const src = parseMac(String(msg.attributes.srcMac ?? '02:53:4F:53:43:01'), [0x02, 0x53, 0x4f, 0x53, 0x43, 0x01]);
    return Buffer.concat([dst, src, Buffer.from([0x88, 0xa4]), ecatHdr, dgramBuf]);
  },
};

// ============================================================================
// 5. CANOPEN (CiA 301 OVER ISO 11898 CAN — SDO, NMT, PDO, EMCY, HEARTBEAT)
// ============================================================================

const CANOPEN_NMT_COMMANDS: Record<number, string> = {
  0x01: 'Start Remote Node',
  0x02: 'Stop Remote Node',
  0x80: 'Enter Pre-Operational',
  0x81: 'Reset Node',
  0x82: 'Reset Communication',
};

const CANOPEN_HEARTBEAT_STATES: Record<number, string> = {
  0x00: 'Boot-up',
  0x04: 'Stopped',
  0x05: 'Operational',
  0x7f: 'Pre-Operational',
};

export const canopenIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'canopen_cia301',
  name: 'CANopen (CiA 301 SDO / PDO / NMT / Heartbeat)',
  osiLayer: 7,
  spannedLayers: [7, 2, 1],
  version: 'CiA-301-v4.2',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.canopen', 'cap.industrial.sdo_object_dictionary', 'cap.industrial.nmt_control'],
  requiredPermissions: ['hardware:can', 'industrial:canopen'],
  hardwareRequirementNote:
    'Software CiA 301 CANopen codec active; physical bus access requires a CAN transceiver + Linux SocketCAN interface.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    // Supports either 'COPEN' + 2-byte cobId BE + 1-byte dlc + data[dlc]
    // OR standard SocketCAN 'CANF' + 4-byte cobId BE + 1-byte dlc + data[dlc] when valid CiA 301 COB-ID + framing matches
    let cobId = -1;
    let payload: Buffer | null = null;
    let explicitTag = false;

    if (raw.length >= 8 && raw.subarray(0, 5).toString('ascii') === 'COPEN') {
      cobId = raw.readUInt16BE(5) & 0x7ff;
      const dlc = raw[7]!;
      if (dlc > 8 || raw.length !== 8 + dlc) return null;
      payload = raw.subarray(8);
      explicitTag = true;
    } else if (raw.length >= 9 && raw.subarray(0, 4).toString('ascii') === 'CANF') {
      const rawId = raw.readUInt32BE(4);
      if ((rawId & 0x80000000) !== 0) return null; // CiA 301 standard uses 11-bit COB-ID
      cobId = rawId & 0x7ff;
      const dlc = raw[8]!;
      if (dlc > 8 || raw.length !== 9 + dlc) return null;
      payload = raw.subarray(9);
    } else {
      return null;
    }

    const funcCode = cobId & 0x780;
    const nodeId = cobId & 0x07f;
    const fields: Record<string, unknown> = {
      cobIdHex: `0x${cobId.toString(16).padStart(3, '0').toUpperCase()}`,
      functionCodeHex: `0x${funcCode.toString(16).padStart(3, '0').toUpperCase()}`,
      nodeId,
      dlc: payload.length,
    };

    if (cobId === 0x000 && payload.length === 2) {
      const nmtCmd = payload[0]!;
      if (!CANOPEN_NMT_COMMANDS[nmtCmd]) return null;
      fields.service = 'NMT_Module_Control';
      fields.nmtCommandHex = `0x${nmtCmd.toString(16).padStart(2, '0').toUpperCase()}`;
      fields.nmtCommandName = CANOPEN_NMT_COMMANDS[nmtCmd];
      fields.targetNodeId = payload[1]!;
    } else if (cobId === 0x080 && payload.length <= 1) {
      fields.service = 'SYNC';
      if (payload.length === 1) fields.syncCounter = payload[0]!;
    } else if (funcCode === 0x080 && nodeId >= 1 && payload.length === 8) {
      fields.service = 'EMCY';
      fields.emergencyErrorCodeHex = `0x${payload.readUInt16LE(0).toString(16).padStart(4, '0').toUpperCase()}`;
      fields.errorRegisterHex = `0x${payload[2]!.toString(16).padStart(2, '0').toUpperCase()}`;
      fields.manufacturerSpecificHex = payload.subarray(3).toString('hex').toUpperCase();
    } else if ((funcCode === 0x600 || funcCode === 0x580) && nodeId >= 1 && payload.length === 8) {
      // SDO Client->Server (0x600+nodeId) or Server->Client (0x580+nodeId)
      const cs = payload[0]!;
      const validCs = [0x40, 0x43, 0x47, 0x4b, 0x4f, 0x23, 0x27, 0x2b, 0x2f, 0x60, 0x80];
      if (!validCs.includes(cs)) return null;
      const odIndex = payload.readUInt16LE(1);
      const odSubIndex = payload[3]!;
      const valueU32 = payload.readUInt32LE(4);
      fields.service = funcCode === 0x600 ? 'SDO_Request' : 'SDO_Response';
      fields.commandSpecifierHex = `0x${cs.toString(16).padStart(2, '0').toUpperCase()}`;
      fields.sdoOperation =
        cs === 0x40
          ? 'Upload_Read_Request'
          : cs === 0x60
            ? 'Download_Write_Confirm'
            : cs === 0x80
              ? 'SDO_Abort'
              : (cs & 0xe0) === 0x40
                ? 'Upload_Read_Response'
                : 'Download_Write_Request';
      fields.objectIndexHex = `0x${odIndex.toString(16).padStart(4, '0').toUpperCase()}`;
      fields.subIndex = odSubIndex;
      fields.valueUint32LE = valueU32;
      fields.dataHex = payload.subarray(4).toString('hex').toUpperCase();
    } else if (funcCode === 0x700 && nodeId >= 1 && payload.length === 1 && CANOPEN_HEARTBEAT_STATES[payload[0]!]) {
      fields.service = 'NMT_Heartbeat';
      fields.nmtStateCode = payload[0]!;
      fields.nmtStateName = CANOPEN_HEARTBEAT_STATES[payload[0]!];
    } else if (
      explicitTag &&
      nodeId >= 1 &&
      [0x180, 0x200, 0x280, 0x300, 0x380, 0x400, 0x480, 0x500].includes(funcCode)
    ) {
      const pdoDirection = (funcCode & 0x080) !== 0 ? 'TPDO' : 'RPDO';
      const pdoNum = Math.floor((funcCode - 0x180) / 0x100) + 1;
      fields.service = `${pdoDirection}${pdoNum}`;
      fields.processDataHex = payload.toString('hex').toUpperCase();
    } else {
      // Leave arbitrary CAN 2.0 frames to generic `can_frame` adapter so we never false-match!
      return null;
    }

    return {
      identified: true,
      protocolId: 'canopen_cia301',
      protocolName: 'CANopen (CiA 301 SDO / PDO / NMT / Heartbeat)',
      osiLayer: 7,
      spannedLayers: [7, 2, 1],
      protocolVersion: 'CiA-301-v4.2',
      confidence: 0.995,
      framingType: 'canopen_cia301_frame',
      encoding: 'binary',
      fields,
      payloadBytesHex: payload.toString('hex'),
      inferredCapabilities: ['cap.industrial.canopen', 'cap.industrial.sdo_object_dictionary', 'cap.industrial.nmt_control'],
      requiredPermissions: ['hardware:can', 'industrial:canopen'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const nodeId = Math.max(1, Math.min(127, Number(msg.attributes.nodeId ?? 1)));
    const service = String(msg.attributes.service ?? 'SDO_Request');

    if (service === 'NMT_Module_Control') {
      const cmd = Number(msg.attributes.nmtCommand ?? 0x01) & 0xff;
      const hdr = Buffer.alloc(9);
      hdr.write('CANF', 0, 'ascii');
      hdr.writeUInt32BE(0x000, 4);
      hdr[8] = 2;
      return Buffer.concat([hdr, Buffer.from([cmd, nodeId])]);
    }

    // Default: CiA 301 SDO Expedited Upload (Read) or Download (Write)
    const isWrite = msg.attributes.valueUint32LE !== undefined || msg.attributes.registerValue !== undefined;
    const odIndex = Math.max(0, Math.min(0xffff, Number(msg.attributes.objectIndex ?? 0x1000)));
    const subIndex = Math.max(0, Math.min(0xff, Number(msg.attributes.subIndex ?? 0)));
    const val = Number(msg.attributes.valueUint32LE ?? msg.attributes.registerValue ?? 0) >>> 0;

    const cobId = 0x600 + nodeId;
    const hdr = Buffer.alloc(9);
    hdr.write('CANF', 0, 'ascii');
    hdr.writeUInt32BE(cobId, 4);
    hdr[8] = 8;

    const payload = Buffer.alloc(8);
    payload[0] = isWrite ? 0x23 : 0x40; // 0x23 = Expedited 4-byte Write, 0x40 = Upload Read Request
    payload.writeUInt16LE(odIndex, 1);
    payload[3] = subIndex;
    payload.writeUInt32LE(isWrite ? val : 0, 4);
    return Buffer.concat([hdr, payload]);
  },
};

// ============================================================================
// 6. PROFIBUS DP (IEC 61158 FDL SD1 / SD2 / SD3 / SD4 + FCS VERIFICATION)
// ============================================================================

const PROFIBUS_SAP_NAMES: Record<number, string> = {
  0x38: 'Rd_Inp',
  0x39: 'Rd_Outp',
  0x3a: 'Global_Control',
  0x3b: 'Get_Cfg',
  0x3c: 'Slave_Diag',
  0x3d: 'Set_Prm',
  0x3e: 'Chk_Cfg',
};

export const profibusDpIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'profibus_dp',
  name: 'PROFIBUS DP Fieldbus Frame (FDL SD1–SD4 / FCS Verified)',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: 'IEC-61158-DP',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.profibus_dp', 'cap.industrial.fieldbus_diag'],
  requiredPermissions: ['hardware:serial', 'industrial:profibus'],
  hardwareRequirementNote:
    'Software PROFIBUS DP FDL codec active; physical high-speed RS-485 bus requires a PROFIBUS DP master ASIC or USB-PROFIBUS interface.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 3) return null;
    const sd = raw[0]!;

    // SD4 Token Passing Frame: DC DA SA
    if (sd === 0xdc && raw.length === 3) {
      const da = raw[1]!;
      const sa = raw[2]!;
      if (da > 127 || sa > 127) return null;
      return {
        identified: true,
        protocolId: 'profibus_dp',
        protocolName: 'PROFIBUS DP Fieldbus Frame (FDL SD1–SD4 / FCS Verified)',
        osiLayer: 2,
        spannedLayers: [7, 2, 1],
        protocolVersion: 'IEC-61158-DP',
        confidence: 0.9,
        framingType: 'profibus_sd4_token',
        encoding: 'binary',
        fields: { startDelimiter: 'SD4 (0xDC)', frameKind: 'Token_Pass', destinationAddress: da, sourceAddress: sa },
        payloadBytesHex: '',
        inferredCapabilities: ['cap.industrial.profibus_dp'],
        requiredPermissions: ['hardware:serial', 'industrial:profibus'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    }

    // All SD1/SD2/SD3 frames MUST end with End Delimiter 0x16
    if (raw[raw.length - 1] !== 0x16) return null;

    // SD1 Fixed-length Status/FDL Request: 10 DA SA FC FCS 16
    if (sd === 0x10 && raw.length === 6) {
      const fcs = raw[4]!;
      if (computeProfibusFcs(raw.subarray(1, 4)) !== fcs) return null;
      const da = raw[1]! & 0x7f;
      const sa = raw[2]! & 0x7f;
      const fc = raw[3]!;
      return {
        identified: true,
        protocolId: 'profibus_dp',
        protocolName: 'PROFIBUS DP Fieldbus Frame (FDL SD1–SD4 / FCS Verified)',
        osiLayer: 2,
        spannedLayers: [7, 2, 1],
        protocolVersion: 'IEC-61158-DP',
        confidence: 0.98,
        framingType: 'profibus_sd1_fixed',
        encoding: 'binary',
        checksumValid: true,
        fields: {
          startDelimiter: 'SD1 (0x10)',
          frameKind: 'FDL_Status_Request',
          destinationAddress: da,
          sourceAddress: sa,
          functionCodeHex: `0x${fc.toString(16).padStart(2, '0').toUpperCase()}`,
          fcsHex: `0x${fcs.toString(16).padStart(2, '0').toUpperCase()}`,
        },
        payloadBytesHex: '',
        inferredCapabilities: ['cap.industrial.profibus_dp', 'cap.industrial.fieldbus_diag'],
        requiredPermissions: ['hardware:serial', 'industrial:profibus'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    }

    // SD2 Variable-length Data Frame: 68 LE LEr 68 DA SA FC [DSAP] [SSAP] DU... FCS 16
    if (sd === 0x68 && raw.length >= 9) {
      const le = raw[1]!;
      const ler = raw[2]!;
      if (le !== ler || raw[3] !== 0x68) return null;
      if (le < 3 || raw.length !== 4 + le + 2) return null;
      const body = raw.subarray(4, 4 + le);
      const fcs = raw[4 + le]!;
      if (computeProfibusFcs(body) !== fcs) return null;

      const daRaw = body[0]!;
      const saRaw = body[1]!;
      const fc = body[2]!;
      const hasDsap = (daRaw & 0x80) !== 0;
      const hasSsap = (saRaw & 0x80) !== 0;
      let cursor = 3;
      let dsap: number | undefined;
      let ssap: number | undefined;
      if (hasDsap && cursor < body.length) dsap = body[cursor++]!;
      if (hasSsap && cursor < body.length) ssap = body[cursor++]!;
      const du = body.subarray(cursor);

      return {
        identified: true,
        protocolId: 'profibus_dp',
        protocolName: 'PROFIBUS DP Fieldbus Frame (FDL SD1–SD4 / FCS Verified)',
        osiLayer: 2,
        spannedLayers: [7, 2, 1],
        protocolVersion: 'IEC-61158-DP',
        confidence: 0.99,
        framingType: 'profibus_sd2_variable',
        encoding: 'binary',
        checksumValid: true,
        fields: {
          startDelimiter: 'SD2 (0x68)',
          frameKind: 'DP_Variable_Data',
          length: le,
          destinationAddress: daRaw & 0x7f,
          sourceAddress: saRaw & 0x7f,
          functionCodeHex: `0x${fc.toString(16).padStart(2, '0').toUpperCase()}`,
          ...(dsap !== undefined ? { dsapHex: `0x${dsap.toString(16).padStart(2, '0').toUpperCase()}`, dsapName: PROFIBUS_SAP_NAMES[dsap] } : {}),
          ...(ssap !== undefined ? { ssapHex: `0x${ssap.toString(16).padStart(2, '0').toUpperCase()}`, ssapName: PROFIBUS_SAP_NAMES[ssap] } : {}),
          dataUnitHex: du.toString('hex').toUpperCase(),
          fcsHex: `0x${fcs.toString(16).padStart(2, '0').toUpperCase()}`,
        },
        payloadBytesHex: du.toString('hex'),
        inferredCapabilities: ['cap.industrial.profibus_dp', 'cap.industrial.fieldbus_diag'],
        requiredPermissions: ['hardware:serial', 'industrial:profibus'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    }

    // SD3 Fixed 8-byte Data Frame: A2 DA SA FC DU[8] FCS 16
    if (sd === 0xa2 && raw.length === 14) {
      const body = raw.subarray(1, 12);
      const fcs = raw[12]!;
      if (computeProfibusFcs(body) !== fcs) return null;
      return {
        identified: true,
        protocolId: 'profibus_dp',
        protocolName: 'PROFIBUS DP Fieldbus Frame (FDL SD1–SD4 / FCS Verified)',
        osiLayer: 2,
        spannedLayers: [7, 2, 1],
        protocolVersion: 'IEC-61158-DP',
        confidence: 0.98,
        framingType: 'profibus_sd3_fixed8',
        encoding: 'binary',
        checksumValid: true,
        fields: {
          startDelimiter: 'SD3 (0xA2)',
          frameKind: 'DP_Fixed_8B_Data',
          destinationAddress: body[0]! & 0x7f,
          sourceAddress: body[1]! & 0x7f,
          functionCodeHex: `0x${body[2]!.toString(16).padStart(2, '0').toUpperCase()}`,
          dataUnitHex: body.subarray(3).toString('hex').toUpperCase(),
          fcsHex: `0x${fcs.toString(16).padStart(2, '0').toUpperCase()}`,
        },
        payloadBytesHex: body.subarray(3).toString('hex'),
        inferredCapabilities: ['cap.industrial.profibus_dp'],
        requiredPermissions: ['hardware:serial', 'industrial:profibus'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    }

    return null;
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const da = Math.max(0, Math.min(126, Number(msg.attributes.destinationAddress ?? msg.attributes.slaveAddress ?? 5)));
    const sa = Math.max(0, Math.min(126, Number(msg.attributes.sourceAddress ?? 2)));
    const fc = Number(msg.attributes.functionCode ?? 0x5d) & 0xff; // SRD_High
    const dsap = msg.attributes.dsap !== undefined ? Number(msg.attributes.dsap) & 0xff : 0x3c; // Slave_Diag default
    const ssap = msg.attributes.ssap !== undefined ? Number(msg.attributes.ssap) & 0xff : 0x3e;
    const du = msg.attributes.dataUnitHex
      ? Buffer.from(String(msg.attributes.dataUnitHex).replace(/\s+/g, ''), 'hex').subarray(0, 64)
      : Buffer.from(msg.action.slice(0, 16), 'utf8');

    const body = Buffer.concat([Buffer.from([da | 0x80, sa | 0x80, fc, dsap, ssap]), du]);
    const fcs = computeProfibusFcs(body);
    return Buffer.concat([Buffer.from([0x68, body.length, body.length, 0x68]), body, Buffer.from([fcs, 0x16])]);
  },
};

// ============================================================================
// 7. OPC UA BINARY PROTOCOL (IEC 62541-6 — HEL / ACK / ERR / OPN / CLO / MSG)
// ============================================================================

const OPC_UA_SERVICE_NODES: Record<number, string> = {
  428: 'GetEndpointsRequest',
  431: 'GetEndpointsResponse',
  461: 'CreateSessionRequest',
  464: 'CreateSessionResponse',
  527: 'BrowseRequest',
  530: 'BrowseResponse',
  631: 'ReadRequest',
  634: 'ReadResponse',
  673: 'WriteRequest',
  676: 'WriteResponse',
};

export const opcUaBinaryIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'opc_ua_binary',
  name: 'OPC UA Binary Protocol (IEC 62541-6 opc.tcp://)',
  osiLayer: 7,
  spannedLayers: [7, 6, 5, 4],
  version: 'IEC-62541-6',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.opc_ua', 'cap.industrial.structured_information_model'],
  requiredPermissions: ['network:tcp', 'industrial:opc_ua'],
  hardwareRequirementNote:
    'Full IEC 62541-6 binary codec AND live TCP HEL/ACK handshake transport active in Node runtime.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 16) return null;
    const msgType = raw.subarray(0, 3).toString('ascii');
    const chunkType = String.fromCharCode(raw[3]!);
    if (!['HEL', 'ACK', 'ERR', 'OPN', 'CLO', 'MSG'].includes(msgType)) return null;
    if (!['F', 'C', 'A'].includes(chunkType)) return null;

    const msgSize = raw.readUInt32LE(4);
    if (msgSize !== raw.length) return null;

    const fields: Record<string, unknown> = {
      messageType: msgType,
      chunkType,
      messageSize: msgSize,
    };

    if (msgType === 'HEL') {
      if (raw.length < 32) return null;
      fields.protocolVersion = raw.readUInt32LE(8);
      fields.receiveBufferSize = raw.readUInt32LE(12);
      fields.sendBufferSize = raw.readUInt32LE(16);
      fields.maxMessageSize = raw.readUInt32LE(20);
      fields.maxChunkCount = raw.readUInt32LE(24);
      const urlLen = raw.readInt32LE(28);
      if (urlLen < 0 || 32 + urlLen > raw.length) return null;
      fields.endpointUrl = raw.subarray(32, 32 + urlLen).toString('utf8');
    } else if (msgType === 'ACK') {
      if (raw.length < 28) return null;
      fields.protocolVersion = raw.readUInt32LE(8);
      fields.receiveBufferSize = raw.readUInt32LE(12);
      fields.sendBufferSize = raw.readUInt32LE(16);
      fields.maxMessageSize = raw.readUInt32LE(20);
      fields.maxChunkCount = raw.readUInt32LE(24);
    } else if (msgType === 'ERR') {
      const errorCode = raw.readUInt32LE(8);
      const reasonLen = raw.readInt32LE(12);
      fields.statusCodeHex = `0x${errorCode.toString(16).padStart(8, '0').toUpperCase()}`;
      if (reasonLen > 0 && 16 + reasonLen <= raw.length) {
        fields.reason = raw.subarray(16, 16 + reasonLen).toString('utf8');
      }
    } else if (msgType === 'MSG' || msgType === 'OPN' || msgType === 'CLO') {
      if (raw.length < 24) return null;
      fields.secureChannelId = raw.readUInt32LE(8);
      fields.securityTokenId = raw.readUInt32LE(12);
      fields.sequenceNumber = raw.readUInt32LE(16);
      fields.requestId = raw.readUInt32LE(20);
      // Parse FourByte ExpandedNodeId (0x01, namespace, nodeId uint16LE) if present
      if (raw.length >= 28 && raw[24] === 0x01) {
        const ns = raw[25]!;
        const nodeId = raw.readUInt16LE(26);
        fields.serviceNamespace = ns;
        fields.serviceNodeId = nodeId;
        fields.serviceName = OPC_UA_SERVICE_NODES[nodeId] ?? `NodeId_${nodeId}`;
      }
    }

    return {
      identified: true,
      protocolId: 'opc_ua_binary',
      protocolName: 'OPC UA Binary Protocol (IEC 62541-6 opc.tcp://)',
      osiLayer: 7,
      spannedLayers: [7, 6, 5, 4],
      protocolVersion: 'IEC-62541-6',
      confidence: 0.99,
      framingType: `opc_ua_${msgType.toLowerCase()}`,
      encoding: 'binary',
      fields,
      payloadBytesHex: raw.subarray(8).toString('hex'),
      inferredCapabilities: ['cap.industrial.opc_ua', 'cap.industrial.structured_information_model'],
      requiredPermissions: ['network:tcp', 'industrial:opc_ua'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const msgType = String(msg.attributes.messageType ?? 'MSG').toUpperCase();
    if (msgType === 'HEL') {
      const endpointUrl = String(msg.attributes.endpointUrl ?? 'opc.tcp://127.0.0.1:4840/sosc');
      const urlBuf = Buffer.from(endpointUrl, 'utf8');
      const totalLen = 32 + urlBuf.length;
      const out = Buffer.alloc(totalLen);
      out.write('HELF', 0, 'ascii');
      out.writeUInt32LE(totalLen, 4);
      out.writeUInt32LE(0, 8); // ProtocolVersion 0
      out.writeUInt32LE(65536, 12); // ReceiveBufferSize
      out.writeUInt32LE(65536, 16); // SendBufferSize
      out.writeUInt32LE(0, 20); // MaxMessageSize (no limit)
      out.writeUInt32LE(0, 24); // MaxChunkCount
      out.writeInt32LE(urlBuf.length, 28);
      urlBuf.copy(out, 32);
      return out;
    }

    if (msgType === 'ACK') {
      const out = Buffer.alloc(28);
      out.write('ACKF', 0, 'ascii');
      out.writeUInt32LE(28, 4);
      out.writeUInt32LE(0, 8);
      out.writeUInt32LE(65536, 12);
      out.writeUInt32LE(65536, 16);
      out.writeUInt32LE(0, 20);
      out.writeUInt32LE(0, 24);
      return out;
    }

    // Default: OPC UA MSGF carrying a FourByte Service NodeId (631 ReadRequest or 673 WriteRequest) + UTF-8 body
    const serviceNodeId = Number(msg.attributes.serviceNodeId ?? 673);
    const bodyStr = JSON.stringify({
      source: msg.sourceDeviceId,
      target: msg.topicOrTarget,
      action: msg.action,
      attributes: msg.attributes,
    });
    const bodyBuf = Buffer.from(bodyStr, 'utf8');
    const totalLen = 28 + 4 + bodyBuf.length;
    const out = Buffer.alloc(totalLen);
    out.write('MSGF', 0, 'ascii');
    out.writeUInt32LE(totalLen, 4);
    out.writeUInt32LE(Number(msg.attributes.secureChannelId ?? 1) >>> 0, 8);
    out.writeUInt32LE(Number(msg.attributes.securityTokenId ?? 1) >>> 0, 12);
    out.writeUInt32LE(Number(msg.attributes.sequenceNumber ?? 1) >>> 0, 16);
    out.writeUInt32LE(Number(msg.attributes.requestId ?? 1) >>> 0, 20);
    out[24] = 0x01; // FourByte NodeId encoding
    out[25] = 0x00; // Namespace 0
    out.writeUInt16LE(serviceNodeId & 0xffff, 26);
    out.writeInt32LE(bodyBuf.length, 28);
    bodyBuf.copy(out, 32);
    return out;
  },
};

// ============================================================================
// 8. HART (FIELDCOMM SMART INSTRUMENTATION — SHORT & LONG FRAME + XOR-8 PARITY)
// ============================================================================

const HART_COMMANDS: Record<number, string> = {
  0: 'Read Unique Identifier',
  1: 'Read Primary Variable',
  2: 'Read Loop Current & Percent Range',
  3: 'Read Dynamic Variables & Loop Current',
  12: 'Read Message',
  13: 'Read Tag, Descriptor, Date',
  48: 'Read Additional Device Status',
};

const HART_UNITS: Record<number, string> = {
  7: 'bar',
  12: 'kPa',
  32: 'degC',
  33: 'degF',
  39: 'mA',
  57: '%',
};

export const hartIndustrialAdapter: ProtocolReceiverAdapter = {
  protocolId: 'hart_fieldcomm',
  name: 'HART Smart Field Instrumentation Frame (FSK / XOR-8 Verified)',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: 'HART-7',
  supportsEncode: true,
  declaredCapabilities: ['cap.industrial.hart', 'cap.industrial.process_instrumentation'],
  requiredPermissions: ['hardware:serial', 'industrial:hart'],
  hardwareRequirementNote:
    'Software HART Short/Long-address codec & HART-IP UDP adapter active; physical 4–20 mA Bell 202 FSK loop requires a USB/Serial HART modem.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    // Strip standard leading 0xFF preamble bytes (require at least 2 preamble bytes to avoid false matches on random bytes)
    let preambleCount = 0;
    while (preambleCount < raw.length && preambleCount < 20 && raw[preambleCount] === 0xff) {
      preambleCount++;
    }
    if (preambleCount < 2) return null;

    const frame = raw.subarray(preambleCount);
    if (frame.length < 5) return null;

    const delimiter = frame[0]!;
    const isLongAddress = (delimiter & 0x80) !== 0;
    const frameTypeBits = delimiter & 0x07;
    if (![0x01, 0x02, 0x06].includes(frameTypeBits)) return null; // BACK=1, STX=2, ACK=6
    const expansionBytes = (delimiter >> 5) & 0x03;

    const addrLen = isLongAddress ? 5 : 1;
    const minHeaderLen = 1 + addrLen + expansionBytes + 2; // delim + addr + exp + cmd + byteCount
    if (frame.length < minHeaderLen + 1) return null;

    const addrBuf = frame.subarray(1, 1 + addrLen);
    const cmdOffset = 1 + addrLen + expansionBytes;
    const command = frame[cmdOffset]!;
    const byteCount = frame[cmdOffset + 1]!;
    const dataStart = cmdOffset + 2;
    if (dataStart + byteCount + 1 !== frame.length) return null;

    const checksumByte = frame[frame.length - 1]!;
    const expectedChecksum = computeHartXorChecksum(frame.subarray(0, frame.length - 1));
    if (expectedChecksum !== checksumByte) return null;

    const data = frame.subarray(dataStart, dataStart + byteCount);
    const frameTypeName = frameTypeBits === 0x02 ? 'STX_Master_Request' : frameTypeBits === 0x06 ? 'ACK_Slave_Response' : 'BACK_Burst';

    const fields: Record<string, unknown> = {
      preambleBytes: preambleCount,
      delimiterHex: `0x${delimiter.toString(16).padStart(2, '0').toUpperCase()}`,
      addressFormat: isLongAddress ? 'long_5byte' : 'short_1byte',
      frameType: frameTypeName,
      command,
      commandName: HART_COMMANDS[command] ?? `HART_Cmd_${command}`,
      byteCount,
      checksumHex: `0x${checksumByte.toString(16).padStart(2, '0').toUpperCase()}`,
    };

    if (isLongAddress) {
      fields.manufacturerId = addrBuf[0]! & 0x3f;
      fields.deviceType = addrBuf[1]!;
      fields.deviceIdHex = addrBuf.subarray(2, 5).toString('hex').toUpperCase();
    } else {
      fields.pollingAddress = addrBuf[0]! & 0x3f;
    }

    // Parse ACK response status + Primary Variable (Cmd 1) or Dynamic Variables (Cmd 3)
    if (frameTypeBits === 0x06 && data.length >= 2) {
      fields.responseCode = data[0]!;
      fields.deviceStatusHex = `0x${data[1]!.toString(16).padStart(2, '0').toUpperCase()}`;
      const body = data.subarray(2);
      if (command === 1 && body.length === 5) {
        const unitCode = body[0]!;
        const pv = Number(body.readFloatBE(1).toFixed(4));
        fields.unitCode = unitCode;
        fields.unitName = HART_UNITS[unitCode] ?? `Unit_${unitCode}`;
        fields.primaryVariable = pv;
      } else if (command === 3 && body.length >= 9) {
        fields.loopCurrentMa = Number(body.readFloatBE(0).toFixed(4));
        fields.unitCode = body[4]!;
        fields.unitName = HART_UNITS[body[4]!] ?? `Unit_${body[4]!}`;
        fields.primaryVariable = Number(body.readFloatBE(5).toFixed(4));
      } else if (body.length > 0) {
        fields.responseDataHex = body.toString('hex').toUpperCase();
      }
    } else if (data.length > 0) {
      fields.requestDataHex = data.toString('hex').toUpperCase();
    }

    return {
      identified: true,
      protocolId: 'hart_fieldcomm',
      protocolName: 'HART Smart Field Instrumentation Frame (FSK / XOR-8 Verified)',
      osiLayer: 2,
      spannedLayers: [7, 2, 1],
      protocolVersion: 'HART-7',
      confidence: 0.99,
      framingType: isLongAddress ? 'hart_long_frame' : 'hart_short_frame',
      encoding: 'binary',
      checksumValid: true,
      fields,
      payloadBytesHex: data.toString('hex'),
      inferredCapabilities: ['cap.industrial.hart', 'cap.industrial.process_instrumentation'],
      requiredPermissions: ['hardware:serial', 'industrial:hart'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const preamble = Buffer.alloc(5, 0xff);
    const command = Math.max(0, Math.min(255, Number(msg.attributes.command ?? 1)));
    const isAck = msg.attributes.primaryVariable !== undefined;

    if (isAck) {
      // Build a Long-address HART Cmd 1 ACK response carrying IEEE-754 float32 PV
      const delim = 0x86; // Long address + ACK
      const addr = Buffer.from([
        0x80 | (Number(msg.attributes.manufacturerId ?? 0x26) & 0x3f),
        Number(msg.attributes.deviceType ?? 0x06) & 0xff,
        0x01,
        0x02,
        0x03,
      ]);
      const data = Buffer.alloc(7);
      data[0] = 0x00; // Response code OK
      data[1] = 0x00; // Device status OK
      data[2] = Number(msg.attributes.unitCode ?? 32) & 0xff; // degC default
      data.writeFloatBE(Number(msg.attributes.primaryVariable ?? 25.0), 3);
      const body = Buffer.concat([Buffer.from([delim]), addr, Buffer.from([1, data.length]), data]);
      const csum = computeHartXorChecksum(body);
      return Buffer.concat([preamble, body, Buffer.from([csum])]);
    }

    // Default: Short-address HART Master STX Request
    const pollAddr = Number(msg.attributes.pollingAddress ?? 0) & 0x3f;
    const body = Buffer.from([0x02, 0x80 | pollAddr, command, 0x00]);
    const csum = computeHartXorChecksum(body);
    return Buffer.concat([preamble, body, Buffer.from([csum])]);
  },
};

export function createIndustrialProtocolAdapters(): ProtocolReceiverAdapter[] {
  return [
    modbusRtuIndustrialAdapter,
    modbusTcpIndustrialAdapter,
    profinetIndustrialAdapter,
    ethercatIndustrialAdapter,
    canopenIndustrialAdapter,
    profibusDpIndustrialAdapter,
    opcUaBinaryIndustrialAdapter,
    hartIndustrialAdapter,
  ];
}

// ============================================================================
// SEMANTIC INDUSTRIAL COMMAND BUILDER (CONSTRUCT VALID OUTGOING FRAMES)
// ============================================================================

export interface IndustrialCommandBuildRequest {
  protocolId: IndustrialProtocolId;
  operation: string;
  parameters?: Record<string, unknown>;
}

export interface IndustrialCommandBuildResult {
  protocolId: IndustrialProtocolId;
  operation: string;
  frameHex: string;
  byteLength: number;
  verifiedSelfDecode: DecodedProtocolFrame;
}

export function buildIndustrialCommandFrame(req: IndustrialCommandBuildRequest): IndustrialCommandBuildResult {
  const params = req.parameters ?? {};
  const adapterMap = new Map<string, ProtocolReceiverAdapter>(
    createIndustrialProtocolAdapters().map((a) => [a.protocolId, a])
  );
  const adapter = adapterMap.get(req.protocolId);
  if (!adapter || !adapter.encodeFromUniversal) {
    throw new Error(`Unsupported industrial protocol "${req.protocolId}".`);
  }

  const attributes: Record<string, unknown> = { ...params };
  if (req.protocolId === 'serial_modbus_rtu' || req.protocolId === 'modbus_tcp') {
    if (req.operation === 'read_holding_registers') attributes.functionCode = 3;
    else if (req.operation === 'read_input_registers') attributes.functionCode = 4;
    else if (req.operation === 'write_single_register') attributes.functionCode = 6;
    else if (req.operation === 'write_multiple_registers') attributes.functionCode = 16;
  } else if (req.protocolId === 'opc_ua_binary') {
    if (req.operation === 'hello_handshake') attributes.messageType = 'HEL';
    else if (req.operation === 'ack_handshake') attributes.messageType = 'ACK';
    else if (req.operation === 'read_request') {
      attributes.messageType = 'MSG';
      attributes.serviceNodeId = 631;
    } else if (req.operation === 'write_request') {
      attributes.messageType = 'MSG';
      attributes.serviceNodeId = 673;
    }
  } else if (req.protocolId === 'canopen_cia301') {
    if (req.operation === 'nmt_start') {
      attributes.service = 'NMT_Module_Control';
      attributes.nmtCommand = 0x01;
    } else if (req.operation === 'nmt_stop') {
      attributes.service = 'NMT_Module_Control';
      attributes.nmtCommand = 0x02;
    } else if (req.operation === 'sdo_read') {
      attributes.service = 'SDO_Request';
      delete attributes.valueUint32LE;
    } else if (req.operation === 'sdo_write') {
      attributes.service = 'SDO_Request';
      attributes.valueUint32LE = Number(params.valueUint32LE ?? params.value ?? 1);
    }
  } else if (req.protocolId === 'profinet_dcp_rt') {
    if (req.operation === 'rt_cyclic_io') attributes.profinetChannel = 'RT_Class1_Cyclic_IO';
    else attributes.profinetChannel = 'DCP';
  } else if (req.protocolId === 'ethercat_ecat') {
    if (req.operation === 'brd_status') attributes.cmdCode = 7;
    else if (req.operation === 'aprd') attributes.cmdCode = 1;
    else if (req.operation === 'lrw_process_data') attributes.cmdCode = 12;
  } else if (req.protocolId === 'hart_fieldcomm') {
    if (req.operation === 'read_unique_id') attributes.command = 0;
    else if (req.operation === 'read_primary_variable') attributes.command = 1;
    else if (req.operation === 'read_dynamic_variables') attributes.command = 3;
  }

  const normalized: UniversalNormalizedMessage = {
    universalId: `indcmd_${Date.now()}`,
    timestamp: new Date().toISOString(),
    sourceDeviceId: String(params.sourceDeviceId ?? 'sosc.industrial.controller'),
    sourceProtocolId: req.protocolId,
    sourceOsiLayer: adapter.osiLayer,
    messageClass: 'command',
    topicOrTarget: String(params.target ?? req.operation),
    action: req.operation,
    attributes,
    payloadHex: '',
    confidence: 1,
    verifiedStructure: true,
  };

  const frame = adapter.encodeFromUniversal(normalized);
  const verifiedSelfDecode = adapter.detectAndDecode(frame);
  if (!verifiedSelfDecode || !verifiedSelfDecode.identified) {
    throw new Error(`Built frame for "${req.protocolId}" failed specification self-verification.`);
  }

  return {
    protocolId: req.protocolId,
    operation: req.operation,
    frameHex: frame.toString('hex').toUpperCase(),
    byteLength: frame.length,
    verifiedSelfDecode,
  };
}

// ============================================================================
// LIVE INDUSTRIAL TRANSPORT ADAPTER LAYER (TCP, UDP, SERIAL, CAN, RAW ETH)
// ============================================================================

export interface IndustrialTransportStatus {
  transportId: 'tcp_industrial' | 'udp_industrial' | 'serial_rs485_uart' | 'socketcan_can' | 'raw_realtime_ethernet';
  name: string;
  protocolsServed: IndustrialProtocolId[];
  availableOnHost: boolean;
  detectedInterfaces: string[];
  realTimeCapable: boolean;
  honestStatusNote: string;
}

export function inspectIndustrialTransports(): IndustrialTransportStatus[] {
  const netIfaces = Object.entries(os.networkInterfaces())
    .filter(([, addrs]) => (addrs ?? []).some((a) => !a.internal))
    .map(([name]) => name);

  const serialPorts: string[] = [];
  if (process.platform === 'linux' && fs.existsSync('/dev')) {
    try {
      for (const entry of fs.readdirSync('/dev')) {
        if (/^(ttyUSB|ttyACM|ttyAMA|ttyS[0-3]$)/.test(entry)) {
          serialPorts.push(`/dev/${entry}`);
        }
      }
    } catch {
      // ignore
    }
  }

  const canIfaces: string[] = [];
  if (process.platform === 'linux' && fs.existsSync('/sys/class/net')) {
    try {
      for (const entry of fs.readdirSync('/sys/class/net')) {
        if (/^(can|vcan|slcan)\d+/.test(entry)) {
          canIfaces.push(entry);
        }
      }
    } catch {
      // ignore
    }
  }

  const kernelRelease = os.release();
  const hasPreemptRt = /PREEMPT_RT|rt/i.test(kernelRelease);

  return [
    {
      transportId: 'tcp_industrial',
      name: 'Industrial TCP/IP Socket Adapter (Modbus TCP & OPC UA)',
      protocolsServed: ['modbus_tcp', 'opc_ua_binary'],
      availableOnHost: true,
      detectedInterfaces: netIfaces.length > 0 ? netIfaces : ['lo'],
      realTimeCapable: false,
      honestStatusNote:
        'LIVE Node.js TCP socket client active. Can exchange real Modbus TCP (port 502) and OPC UA (opc.tcp:// port 4840) binary frames over reachable networks.',
    },
    {
      transportId: 'udp_industrial',
      name: 'Industrial UDP Datagram Adapter (EtherCAT-UDP & HART-IP)',
      protocolsServed: ['ethercat_ecat', 'hart_fieldcomm'],
      availableOnHost: true,
      detectedInterfaces: netIfaces.length > 0 ? netIfaces : ['lo'],
      realTimeCapable: false,
      honestStatusNote:
        'LIVE Node.js UDP4 socket client active for EtherCAT-over-UDP (port 34980) and HART-IP (port 5094). Suitable for diagnostics/soft-RT; not hard real-time.',
    },
    {
      transportId: 'serial_rs485_uart',
      name: 'Serial / RS-485 / Bell 202 HART Modem Adapter',
      protocolsServed: ['serial_modbus_rtu', 'profibus_dp', 'hart_fieldcomm'],
      availableOnHost: serialPorts.length > 0,
      detectedInterfaces: serialPorts,
      realTimeCapable: false,
      honestStatusNote:
        serialPorts.length > 0
          ? `Detected ${serialPorts.length} host serial device node(s): ${serialPorts.join(', ')}.`
          : 'No physical /dev/ttyUSB* or /dev/ttyACM* serial ports present on this host; codecs remain ready for Web Serial or attached RS-485/HART hardware.',
    },
    {
      transportId: 'socketcan_can',
      name: 'SocketCAN Interface Adapter (ISO 11898 / CANopen)',
      protocolsServed: ['canopen_cia301'],
      availableOnHost: canIfaces.length > 0,
      detectedInterfaces: canIfaces,
      realTimeCapable: false,
      honestStatusNote:
        canIfaces.length > 0
          ? `Detected ${canIfaces.length} Linux SocketCAN interface(s): ${canIfaces.join(', ')}.`
          : 'No Linux SocketCAN (can0/vcan0) interface detected; CiA 301 CANopen codec ready for SocketCAN or USB-CAN bridge.',
    },
    {
      transportId: 'raw_realtime_ethernet',
      name: 'Raw Real-Time Ethernet Adapter (PROFINET 0x8892 & EtherCAT 0x88A4)',
      protocolsServed: ['profinet_dcp_rt', 'ethercat_ecat'],
      availableOnHost: false,
      detectedInterfaces: netIfaces,
      realTimeCapable: hasPreemptRt,
      honestStatusNote: hasPreemptRt
        ? 'PREEMPT_RT kernel detected, but raw AF_PACKET L2 transmission requires CAP_NET_RAW and a dedicated real-time NIC.'
        : `Standard non-RT kernel (${kernelRelease}). Software 0x8892/0x88A4 codecs are active, while deterministic cyclic PROFINET IRT and EtherCAT master control require PREEMPT_RT/RTOS + dedicated NIC/ASIC hardware.`,
    },
  ];
}

export interface LiveIndustrialExchangeResult {
  succeeded: boolean;
  protocolId: 'modbus_tcp' | 'opc_ua_binary' | 'ethercat_ecat' | 'hart_fieldcomm';
  transport: 'tcp' | 'udp';
  host: string;
  port: number;
  latencyMs: number;
  requestHex: string;
  responseHex?: string;
  decodedResponse?: DecodedProtocolFrame;
  error?: string;
  coordination?: {
    arbitratedBy: 'ural';
    resourceKey: string;
    leaseId?: string;
    wasQueued: boolean;
    queueWaitMs: number;
    policy: string;
    deniedByArbitration?: boolean;
  };
}

/**
 * Genuine live TCP/UDP binary exchange against a reachable industrial controller or gateway.
 * Used for real Modbus TCP, OPC UA TCP HEL/ACK, EtherCAT-UDP, and HART-IP communication.
 */
export async function executeLiveIndustrialTransportExchange(params: {
  protocolId: 'modbus_tcp' | 'opc_ua_binary' | 'ethercat_ecat' | 'hart_fieldcomm';
  host: string;
  port: number;
  requestBytes: Buffer;
  timeoutMs?: number;
}): Promise<LiveIndustrialExchangeResult> {
  const started = Date.now();
  const timeoutMs = Math.max(200, Math.min(5000, params.timeoutMs ?? 1500));
  const useUdp = params.protocolId === 'ethercat_ecat' || params.protocolId === 'hart_fieldcomm';
  const adapter = createIndustrialProtocolAdapters().find((a) => a.protocolId === params.protocolId);

  if (useUdp) {
    return new Promise((resolve) => {
      const sock = dgram.createSocket('udp4');
      let settled = false;
      const finish = (res: LiveIndustrialExchangeResult) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          sock.close();
        } catch {
          // ignore
        }
        resolve(res);
      };

      const timer = setTimeout(() => {
        finish({
          succeeded: false,
          protocolId: params.protocolId,
          transport: 'udp',
          host: params.host,
          port: params.port,
          latencyMs: Date.now() - started,
          requestHex: params.requestBytes.toString('hex').toUpperCase(),
          error: `UDP industrial response timed out after ${timeoutMs}ms.`,
        });
      }, timeoutMs);

      sock.once('error', (err) => {
        finish({
          succeeded: false,
          protocolId: params.protocolId,
          transport: 'udp',
          host: params.host,
          port: params.port,
          latencyMs: Date.now() - started,
          requestHex: params.requestBytes.toString('hex').toUpperCase(),
          error: err.message,
        });
      });

      sock.once('message', (msg) => {
        const decoded = adapter?.detectAndDecode(msg) ?? undefined;
        finish({
          succeeded: Boolean(decoded?.identified),
          protocolId: params.protocolId,
          transport: 'udp',
          host: params.host,
          port: params.port,
          latencyMs: Date.now() - started,
          requestHex: params.requestBytes.toString('hex').toUpperCase(),
          responseHex: msg.toString('hex').toUpperCase(),
          decodedResponse: decoded,
          error: decoded?.identified ? undefined : 'Received UDP response did not match expected protocol specification.',
        });
      });

      sock.send(params.requestBytes, params.port, params.host, (err) => {
        if (err) {
          finish({
            succeeded: false,
            protocolId: params.protocolId,
            transport: 'udp',
            host: params.host,
            port: params.port,
            latencyMs: Date.now() - started,
            requestHex: params.requestBytes.toString('hex').toUpperCase(),
            error: err.message,
          });
        }
      });
    });
  }

  // TCP Exchange (Modbus TCP & OPC UA Binary)
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: params.host, port: params.port });
    let settled = false;
    const chunks: Buffer[] = [];

    const finish = (res: LiveIndustrialExchangeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(res);
    };

    const timer = setTimeout(() => {
      finish({
        succeeded: false,
        protocolId: params.protocolId,
        transport: 'tcp',
        host: params.host,
        port: params.port,
        latencyMs: Date.now() - started,
        requestHex: params.requestBytes.toString('hex').toUpperCase(),
        error: `TCP industrial exchange timed out after ${timeoutMs}ms.`,
      });
    }, timeoutMs);

    socket.once('error', (err) => {
      finish({
        succeeded: false,
        protocolId: params.protocolId,
        transport: 'tcp',
        host: params.host,
        port: params.port,
        latencyMs: Date.now() - started,
        requestHex: params.requestBytes.toString('hex').toUpperCase(),
        error: err.message,
      });
    });

    socket.once('connect', () => {
      socket.write(params.requestBytes);
    });

    socket.on('data', (chunk) => {
      chunks.push(chunk);
      const combined = Buffer.concat(chunks);
      if (combined.length > 65536) {
        finish({
          succeeded: false,
          protocolId: params.protocolId,
          transport: 'tcp',
          host: params.host,
          port: params.port,
          latencyMs: Date.now() - started,
          requestHex: params.requestBytes.toString('hex').toUpperCase(),
          error: 'Response exceeded 64KB safety bound.',
        });
        return;
      }
      const decoded = adapter?.detectAndDecode(combined);
      if (decoded?.identified) {
        finish({
          succeeded: true,
          protocolId: params.protocolId,
          transport: 'tcp',
          host: params.host,
          port: params.port,
          latencyMs: Date.now() - started,
          requestHex: params.requestBytes.toString('hex').toUpperCase(),
          responseHex: combined.toString('hex').toUpperCase(),
          decodedResponse: decoded,
        });
      }
    });

    socket.once('end', () => {
      const combined = Buffer.concat(chunks);
      const decoded = combined.length > 0 ? adapter?.detectAndDecode(combined) ?? undefined : undefined;
      finish({
        succeeded: Boolean(decoded?.identified),
        protocolId: params.protocolId,
        transport: 'tcp',
        host: params.host,
        port: params.port,
        latencyMs: Date.now() - started,
        requestHex: params.requestBytes.toString('hex').toUpperCase(),
        responseHex: combined.length > 0 ? combined.toString('hex').toUpperCase() : undefined,
        decodedResponse: decoded,
        error: decoded?.identified ? undefined : 'Peer closed connection without a valid protocol response.',
      });
    });
  });
}
