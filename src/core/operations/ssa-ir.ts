import crypto from 'node:crypto';
import {
  GenericCapabilityOperationDef,
  ManufacturerImplementationDef,
  NormalizedOperationalIntent,
  ResolvedCompatibilityProfile,
  SsaBasicBlock,
  SsaInstruction,
  SsaOperand,
  SsaOptimizationPassReport,
  SsaValidationReport,
  SsaValueClass,
  SsaValueType,
  SupportedCpuArch,
  TranslationDomain,
  UOIC_SSA_VERSION,
  UoicSsaProgram,
} from './types.js';

/**
 * Maps an operation category & implementation method into a strict TranslationDomain.
 * Enforces architectural separation between CPU ISA, OS syscalls, APIs, native ABIs,
 * communication/industrial protocols, hardware buses, and privileged interfaces.
 */
export function resolveOperationDomains(
  op: GenericCapabilityOperationDef,
  impl?: ManufacturerImplementationDef
): { primaryDomain: TranslationDomain; crossedDomains: TranslationDomain[] } {
  const crossed = new Set<TranslationDomain>();
  let primary: TranslationDomain = 'application_api';

  if (impl) {
    switch (impl.executionMethod) {
      case 'usic_bus_operation':
        primary = 'application_api';
        crossed.add('native_abi_thunk');
        break;
      case 'upf_protocol_frame':
        primary = op.category === 'industrial_control' ? 'industrial_protocol' : 'comm_protocol';
        crossed.add('comm_protocol');
        break;
      case 'privilege_pathway_command':
      case 'android_native_agent':
      case 'windows_host_agent':
        primary = 'privileged_interface';
        crossed.add('device_command');
        break;
      case 'secure_element_apdu':
        primary = 'hardware_interface';
        crossed.add('privileged_interface');
        break;
      case 'local_host_inspector':
        primary = op.category === 'security_attestation' ? 'native_abi_thunk' : 'os_syscall';
        crossed.add('cpu_isa');
        break;
    }
  } else {
    switch (op.category) {
      case 'industrial_control':
        primary = 'industrial_protocol';
        break;
      case 'protocol_translation':
      case 'network_diagnostics':
        primary = 'comm_protocol';
        break;
      case 'mobile_device_management':
      case 'windows_host_management':
        primary = 'privileged_interface';
        break;
      case 'host_telemetry':
        primary = 'os_syscall';
        break;
      case 'security_attestation':
        primary = 'native_abi_thunk';
        break;
      default:
        primary = 'application_api';
        break;
    }
  }

  crossed.add(primary);
  return { primaryDomain: primary, crossedDomains: Array.from(crossed) };
}

function bitWidthForType(t: SsaValueType): number {
  switch (t) {
    case 'scalar_i8':
    case 'bool':
      return 8;
    case 'scalar_i16':
      return 16;
    case 'scalar_i32':
      return 32;
    case 'scalar_i64':
    case 'scalar_f64':
    case 'mem_ptr':
    case 'handle_ref':
      return 64;
    case 'vector_v128':
      return 128;
    case 'vector_v256':
      return 256;
    case 'bytes':
    case 'utf8_str':
    case 'json_struct':
      return 0; // dynamically sized payload
    case 'void':
      return 0;
  }
}

function classForType(t: SsaValueType): SsaValueClass {
  if (t.startsWith('scalar_') || t === 'bool') return 'scalar';
  if (t.startsWith('vector_')) return 'vector';
  if (t === 'mem_ptr' || t === 'handle_ref') return 'memory';
  if (t === 'void') return 'void';
  return 'payload';
}

function isTerminator(op: SsaInstruction['opcode']): boolean {
  return op === 'Return' || op === 'Jump' || op === 'BranchCond' || op === 'TrapUnsupported';
}

function computeProgramHash(blocks: SsaBasicBlock[], primaryDomain: TranslationDomain, targetArch: SupportedCpuArch): string {
  const canonical = JSON.stringify({
    ssaVersion: UOIC_SSA_VERSION,
    primaryDomain,
    targetArch,
    blocks: blocks.map((b) => ({
      blockId: b.blockId,
      successors: b.successors,
      instructions: b.instructions.map((i) => ({
        dest: i.dest,
        opcode: i.opcode,
        domain: i.domain,
        resultType: i.resultType,
        operands: i.operands,
        allocatedSlot: i.allocatedSlot,
        targetSymbol: i.targetSymbol,
      })),
    })),
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export interface BuildSsaProgramInput {
  intent: NormalizedOperationalIntent;
  genericOp: GenericCapabilityOperationDef;
  selectedImpl?: ManufacturerImplementationDef;
  targetArch: SupportedCpuArch;
  resourceKey: string;
  executable: boolean;
  blockingReason?: string;
  profile: ResolvedCompatibilityProfile;
}

/**
 * FEX-Emu-inspired SSA IR Emitter + Multi-Pass Optimizer + Virtual Slot Allocator.
 * Strictly clean-room TypeScript implementation:
 *  - Explicitly sized scalar vs vector types
 *  - Explicit guest-memory / syscall / host-thunk / protocol / privilege ops
 *  - Composable optimization passes controlled by Runtime Compatibility Profile
 *  - Preserves every side-effecting and authorization-critical operation
 */
export function buildAndOptimizeSsaProgram(input: BuildSsaProgramInput): {
  program: UoicSsaProgram;
  validation: SsaValidationReport;
} {
  let regCounter = 0;
  const nextReg = () => `%v${++regCounter}`;
  let instCounter = 0;
  const nextInstId = (prefix: string) => `${prefix}_${++instCounter}`;

  const { primaryDomain, crossedDomains } = resolveOperationDomains(input.genericOp, input.selectedImpl);
  const entryInsts: SsaInstruction[] = [];

  // 1. Explicit timeout & priority scalar constants (allows ConstProp & RedundantOpElimination demonstration)
  const timeoutMs = input.genericOp.constraints.maxExecutionTimeoutMs;
  const vTimeoutBase = nextReg();
  entryInsts.push({
    instId: nextInstId('const'),
    dest: vTimeoutBase,
    opcode: 'ConstScalar',
    domain: 'cpu_isa',
    valueClass: 'scalar',
    resultType: 'scalar_i32',
    resultBitWidth: 32,
    operands: [{ kind: 'immediate', value: timeoutMs, type: 'scalar_i32', bitWidth: 32 }],
    hasSideEffects: false,
    annotation: 'Operation base execution timeout (ms)',
  });

  const vZero = nextReg();
  entryInsts.push({
    instId: nextInstId('const'),
    dest: vZero,
    opcode: 'ConstScalar',
    domain: 'cpu_isa',
    valueClass: 'scalar',
    resultType: 'scalar_i32',
    resultBitWidth: 32,
    operands: [{ kind: 'immediate', value: 0, type: 'scalar_i32', bitWidth: 32 }],
    hasSideEffects: false,
    annotation: 'Zero scalar offset',
  });

  // Folded by ConstantPropagationPass -> ConstScalar(timeoutMs)
  const vEffectiveTimeout = nextReg();
  entryInsts.push({
    instId: nextInstId('alu'),
    dest: vEffectiveTimeout,
    opcode: 'ScalarAdd',
    domain: 'cpu_isa',
    valueClass: 'scalar',
    resultType: 'scalar_i32',
    resultBitWidth: 32,
    operands: [
      { kind: 'ssa_ref', value: vTimeoutBase, type: 'scalar_i32', bitWidth: 32 },
      { kind: 'ssa_ref', value: vZero, type: 'scalar_i32', bitWidth: 32 },
    ],
    hasSideEffects: false,
    annotation: 'Effective timeout computation (foldable constant)',
  });

  // Duplicate priority clamp / diagnostic scalar (eligible for RedundantOpEliminationPass / DCE)
  const vPriority = nextReg();
  entryInsts.push({
    instId: nextInstId('const'),
    dest: vPriority,
    opcode: 'ConstScalar',
    domain: 'cpu_isa',
    valueClass: 'scalar',
    resultType: 'scalar_i32',
    resultBitWidth: 32,
    operands: [{ kind: 'immediate', value: input.intent.priority, type: 'scalar_i32', bitWidth: 32 }],
    hasSideEffects: false,
  });

  const vPriorityDup = nextReg();
  entryInsts.push({
    instId: nextInstId('const'),
    dest: vPriorityDup,
    opcode: 'ConstScalar',
    domain: 'cpu_isa',
    valueClass: 'scalar',
    resultType: 'scalar_i32',
    resultBitWidth: 32,
    operands: [{ kind: 'immediate', value: input.intent.priority, type: 'scalar_i32', bitWidth: 32 }],
    hasSideEffects: false,
    annotation: 'Redundant priority constant (candidate for CSE / DCE)',
  });

  // 2. Load structured parameters into typed SSA payload register + explicit guest memory slot
  const vParams = nextReg();
  entryInsts.push({
    instId: nextInstId('param'),
    dest: vParams,
    opcode: 'LoadParam',
    domain: primaryDomain,
    valueClass: 'payload',
    resultType: 'json_struct',
    resultBitWidth: 0,
    operands: [
      {
        kind: 'immediate',
        value: input.intent.parameters,
        type: 'json_struct',
        bitWidth: 0,
      },
    ],
    hasSideEffects: false,
    annotation: 'Normalized Layer-A input parameter struct',
  });

  const vValidatedParams = nextReg();
  entryInsts.push({
    instId: nextInstId('val'),
    dest: vValidatedParams,
    opcode: 'ValidateInput',
    domain: primaryDomain,
    valueClass: 'payload',
    resultType: 'json_struct',
    resultBitWidth: 0,
    operands: [{ kind: 'ssa_ref', value: vParams, type: 'json_struct', bitWidth: 0 }],
    hasSideEffects: false,
    annotation: 'Schema & constraint validation gate',
  });

  // 3. Mandatory SDIM/DACP/SecurityEngine authorization assertion & URAL arbitration fence (NEVER eliminated)
  const vAuthToken = nextReg();
  entryInsts.push({
    instId: nextInstId('auth'),
    dest: vAuthToken,
    opcode: 'AssertAuthority',
    domain: 'privileged_interface',
    valueClass: 'scalar',
    resultType: 'bool',
    resultBitWidth: 8,
    operands: [
      { kind: 'symbol', value: input.intent.actorId, type: 'utf8_str', bitWidth: 0 },
      { kind: 'symbol', value: input.genericOp.requiredPrivilege, type: 'utf8_str', bitWidth: 0 },
    ],
    hasSideEffects: true,
    targetSymbol: 'SDIM+DACP+SecurityEngine',
    annotation: 'Mandatory live authority & revocation check',
  });

  const vLeaseHandle = nextReg();
  entryInsts.push({
    instId: nextInstId('ural'),
    dest: vLeaseHandle,
    opcode: 'AcquireUralFence',
    domain: 'privileged_interface',
    valueClass: 'memory',
    resultType: 'handle_ref',
    resultBitWidth: 64,
    operands: [
      { kind: 'symbol', value: input.resourceKey, type: 'utf8_str', bitWidth: 0 },
      { kind: 'ssa_ref', value: vPriority, type: 'scalar_i32', bitWidth: 32 },
      { kind: 'ssa_ref', value: vEffectiveTimeout, type: 'scalar_i32', bitWidth: 32 },
    ],
    hasSideEffects: true,
    targetSymbol: 'URAL.requestLease',
    annotation: 'Mandatory URAL resource lease & ordering fence',
  });

  // Explicit control-flow split: executable dispatch block vs fail-closed trap block
  entryInsts.push({
    instId: nextInstId('br'),
    opcode: 'BranchCond',
    domain: 'cpu_isa',
    valueClass: 'control',
    resultType: 'void',
    resultBitWidth: 0,
    operands: [
      { kind: 'ssa_ref', value: vAuthToken, type: 'bool', bitWidth: 8 },
      { kind: 'block_ref', value: input.executable ? 'bb_execute' : 'bb_trap', type: 'void', bitWidth: 0 },
      { kind: 'block_ref', value: 'bb_trap', type: 'void', bitWidth: 0 },
    ],
    hasSideEffects: true,
    annotation: 'Branch to execution pathway or fail-closed trap',
  });

  const entryBlock: SsaBasicBlock = {
    blockId: 'bb_entry',
    label: 'entry_validate_and_authorize',
    predecessors: [],
    successors: input.executable ? ['bb_execute', 'bb_trap'] : ['bb_trap'],
    instructions: entryInsts,
  };

  // Execution block (only reachable when executable=true)
  const execInsts: SsaInstruction[] = [];
  const vExecResult = nextReg();
  const method = input.selectedImpl?.executionMethod ?? 'local_host_inspector';
  const execOpcode: SsaInstruction['opcode'] =
    method === 'usic_bus_operation'
      ? 'BusOperationCall'
      : method === 'upf_protocol_frame'
        ? 'ProtocolFrameEmit'
        : method === 'local_host_inspector'
          ? input.genericOp.category === 'security_attestation'
            ? 'HostThunkCall'
            : 'SyscallInvoke'
          : 'PrivilegeBoundaryCall';

  execInsts.push({
    instId: nextInstId('exec'),
    dest: vExecResult,
    opcode: execOpcode,
    domain: primaryDomain,
    valueClass: 'payload',
    resultType: 'json_struct',
    resultBitWidth: 0,
    operands: [
      { kind: 'ssa_ref', value: vLeaseHandle, type: 'handle_ref', bitWidth: 64 },
      { kind: 'ssa_ref', value: vValidatedParams, type: 'json_struct', bitWidth: 0 },
    ],
    hasSideEffects: true,
    targetSymbol: input.selectedImpl?.implementationId ?? input.genericOp.operationKey,
    annotation: `Domain-isolated dispatch (${primaryDomain} -> ${method})`,
  });

  // Explicit vector-lane cryptographic digest verification (separates vector_v256 SHA-256 from scalar ops)
  const vDigest256 = nextReg();
  execInsts.push({
    instId: nextInstId('vec'),
    dest: vDigest256,
    opcode: 'VectorHashDigest',
    domain: 'native_abi_thunk',
    valueClass: 'vector',
    resultType: 'vector_v256',
    resultBitWidth: 256,
    operands: [{ kind: 'ssa_ref', value: vExecResult, type: 'json_struct', bitWidth: 0 }],
    hasSideEffects: false,
    targetSymbol: 'bridge.crypto.sha256_native',
    annotation: '256-bit vector SHA-256 digest via native crypto bridge',
  });

  const vVerified = nextReg();
  execInsts.push({
    instId: nextInstId('ver'),
    dest: vVerified,
    opcode: 'VerifyDigest',
    domain: 'native_abi_thunk',
    valueClass: 'scalar',
    resultType: 'bool',
    resultBitWidth: 8,
    operands: [
      { kind: 'ssa_ref', value: vExecResult, type: 'json_struct', bitWidth: 0 },
      { kind: 'ssa_ref', value: vDigest256, type: 'vector_v256', bitWidth: 256 },
    ],
    hasSideEffects: true,
    annotation: 'Required-field & SHA-256 integrity verification',
  });

  execInsts.push({
    instId: nextInstId('ret'),
    opcode: 'Return',
    domain: 'cpu_isa',
    valueClass: 'control',
    resultType: 'void',
    resultBitWidth: 0,
    operands: [
      { kind: 'ssa_ref', value: vExecResult, type: 'json_struct', bitWidth: 0 },
      { kind: 'ssa_ref', value: vVerified, type: 'bool', bitWidth: 8 },
    ],
    hasSideEffects: true,
  });

  const executeBlock: SsaBasicBlock = {
    blockId: 'bb_execute',
    label: 'domain_dispatch_and_verify',
    predecessors: input.executable ? ['bb_entry'] : [],
    successors: [],
    instructions: execInsts,
  };

  // Fail-closed trap block (explicit unsupported/denied handling)
  const trapBlock: SsaBasicBlock = {
    blockId: 'bb_trap',
    label: 'fail_closed_trap',
    predecessors: ['bb_entry'],
    successors: [],
    instructions: [
      {
        instId: nextInstId('trap'),
        opcode: 'TrapUnsupported',
        domain: 'privileged_interface',
        valueClass: 'control',
        resultType: 'void',
        resultBitWidth: 0,
        operands: [
          {
            kind: 'immediate',
            value: input.blockingReason ?? 'Authorization or compatibility boundary failed closed.',
            type: 'utf8_str',
            bitWidth: 0,
          },
        ],
        hasSideEffects: true,
        annotation: 'Explicit non-escalating fail-closed trap',
      },
    ],
  };

  let blocks: SsaBasicBlock[] = [entryBlock, executeBlock, trapBlock];
  const totalInstructionsBeforeOpt = blocks.reduce((acc, b) => acc + b.instructions.length, 0);
  const optimizationPasses: SsaOptimizationPassReport[] = [];

  if (input.profile.enableSsaOptimizations) {
    // Pass 1: Constant Propagation & Folding (FEX ConstProp analogue)
    const p1 = runConstantPropagationPass(blocks);
    blocks = p1.blocks;
    optimizationPasses.push(p1.report);

    // Pass 2: Redundant Pure Operation Elimination / CSE (FEX RedundantFlagCalculationElimination analogue)
    const p2 = runRedundantOpEliminationPass(blocks);
    blocks = p2.blocks;
    optimizationPasses.push(p2.report);

    // Pass 3: Dead Code & Unreachable Block Elimination
    const p3 = runDeadCodeEliminationPass(blocks, 'bb_entry');
    blocks = p3.blocks;
    optimizationPasses.push(p3.report);
  }

  // Pass 4: Virtual Execution Slot Allocation (FEX RegisterAllocationPass analogue — always runs)
  const p4 = runVirtualSlotAllocationPass(blocks, input.targetArch);
  blocks = p4.blocks;
  optimizationPasses.push(p4.report);

  const totalInstructionsAfterOpt = blocks.reduce((acc, b) => acc + b.instructions.length, 0);
  const programHashSha256 = computeProgramHash(blocks, primaryDomain, input.targetArch);

  const program: UoicSsaProgram = {
    ssaVersion: UOIC_SSA_VERSION,
    programId: `ssa_${crypto.randomBytes(6).toString('hex')}`,
    operationKey: input.genericOp.operationKey,
    primaryDomain,
    crossedDomains,
    targetArch: input.targetArch,
    entryBlockId: 'bb_entry',
    blocks,
    optimizationPasses,
    totalInstructionsBeforeOpt,
    totalInstructionsAfterOpt,
    allocatedVirtualSlots: p4.report.slotsAllocated,
    programHashSha256,
  };

  const validation = validateSsaProgram(program);
  return { program, validation };
}

function runConstantPropagationPass(blocks: SsaBasicBlock[]): {
  blocks: SsaBasicBlock[];
  report: SsaOptimizationPassReport;
} {
  const start = performance.now();
  const instructionsBefore = blocks.reduce((acc, b) => acc + b.instructions.length, 0);
  const constMap = new Map<string, { value: number | string | boolean; type: SsaValueType; bitWidth: number }>();
  let constantsFolded = 0;

  const outBlocks = blocks.map((b) => {
    const nextInsts = b.instructions.map((inst) => {
      if (inst.opcode === 'ConstScalar' && inst.dest && inst.operands[0]?.kind === 'immediate') {
        const val = inst.operands[0].value;
        if (typeof val === 'number' || typeof val === 'boolean') {
          constMap.set(inst.dest, { value: val, type: inst.resultType, bitWidth: inst.resultBitWidth });
        }
        return inst;
      }

      if (
        (inst.opcode === 'ScalarAdd' || inst.opcode === 'ScalarMul' || inst.opcode === 'ScalarCmpEq') &&
        inst.dest &&
        inst.operands.length === 2
      ) {
        const lhs = resolveNumericOperand(inst.operands[0]!, constMap);
        const rhs = resolveNumericOperand(inst.operands[1]!, constMap);
        if (lhs !== undefined && rhs !== undefined) {
          constantsFolded++;
          let foldedVal: number | boolean;
          if (inst.opcode === 'ScalarAdd') foldedVal = lhs + rhs;
          else if (inst.opcode === 'ScalarMul') foldedVal = lhs * rhs;
          else foldedVal = lhs === rhs;
          constMap.set(inst.dest, { value: foldedVal, type: inst.resultType, bitWidth: inst.resultBitWidth });
          return {
            ...inst,
            opcode: 'ConstScalar' as const,
            operands: [{ kind: 'immediate' as const, value: foldedVal, type: inst.resultType, bitWidth: inst.resultBitWidth }],
            annotation: `${inst.annotation ?? 'ALU'} [folded=${String(foldedVal)}]`,
          };
        }
      }
      return inst;
    });
    return { ...b, instructions: nextInsts };
  });

  const instructionsAfter = outBlocks.reduce((acc, b) => acc + b.instructions.length, 0);
  return {
    blocks: outBlocks,
    report: {
      passName: 'ConstantPropagationPass',
      applied: true,
      instructionsBefore,
      instructionsAfter,
      constantsFolded,
      deadOpsEliminated: 0,
      redundantOpsEliminated: 0,
      slotsAllocated: 0,
      durationMicros: Math.max(1, Math.round((performance.now() - start) * 1000)),
    },
  };
}

function resolveNumericOperand(
  op: SsaOperand,
  constMap: Map<string, { value: number | string | boolean; type: SsaValueType; bitWidth: number }>
): number | undefined {
  if (op.kind === 'immediate' && typeof op.value === 'number') return op.value;
  if (op.kind === 'ssa_ref' && typeof op.value === 'string') {
    const entry = constMap.get(op.value);
    if (entry && typeof entry.value === 'number') return entry.value;
  }
  return undefined;
}

function runRedundantOpEliminationPass(blocks: SsaBasicBlock[]): {
  blocks: SsaBasicBlock[];
  report: SsaOptimizationPassReport;
} {
  const start = performance.now();
  const instructionsBefore = blocks.reduce((acc, b) => acc + b.instructions.length, 0);
  const replacementMap = new Map<string, string>();
  let redundantOpsEliminated = 0;

  const outBlocks = blocks.map((b) => {
    const seenPureExpr = new Map<string, string>();
    const kept: SsaInstruction[] = [];

    for (const rawInst of b.instructions) {
      // Rewrite operands using any previously eliminated alias
      const inst: SsaInstruction = {
        ...rawInst,
        operands: rawInst.operands.map((o) =>
          o.kind === 'ssa_ref' && typeof o.value === 'string' && replacementMap.has(o.value)
            ? { ...o, value: replacementMap.get(o.value)! }
            : o
        ),
      };

      if (!inst.hasSideEffects && inst.dest) {
        const exprKey = JSON.stringify({
          opcode: inst.opcode,
          resultType: inst.resultType,
          operands: inst.operands,
        });
        const existingDef = seenPureExpr.get(exprKey);
        if (existingDef) {
          replacementMap.set(inst.dest, existingDef);
          redundantOpsEliminated++;
          continue;
        }
        seenPureExpr.set(exprKey, inst.dest);
      }
      kept.push(inst);
    }

    return { ...b, instructions: kept };
  });

  const instructionsAfter = outBlocks.reduce((acc, b) => acc + b.instructions.length, 0);
  return {
    blocks: outBlocks,
    report: {
      passName: 'RedundantOpEliminationPass',
      applied: true,
      instructionsBefore,
      instructionsAfter,
      constantsFolded: 0,
      deadOpsEliminated: 0,
      redundantOpsEliminated,
      slotsAllocated: 0,
      durationMicros: Math.max(1, Math.round((performance.now() - start) * 1000)),
    },
  };
}

function runDeadCodeEliminationPass(
  blocks: SsaBasicBlock[],
  entryBlockId: string
): {
  blocks: SsaBasicBlock[];
  report: SsaOptimizationPassReport;
} {
  const start = performance.now();
  const instructionsBefore = blocks.reduce((acc, b) => acc + b.instructions.length, 0);

  // 1. Prune unreachable CFG blocks via BFS from entryBlockId
  const blockMap = new Map(blocks.map((b) => [b.blockId, b]));
  const reachable = new Set<string>();
  const queue = [entryBlockId];
  while (queue.length > 0) {
    const id = queue.shift()!;
    if (reachable.has(id)) continue;
    const blk = blockMap.get(id);
    if (!blk) continue;
    reachable.add(id);
    for (const succ of blk.successors) {
      if (!reachable.has(succ)) queue.push(succ);
    }
  }

  let liveBlocks = blocks
    .filter((b) => reachable.has(b.blockId))
    .map((b) => ({
      ...b,
      predecessors: b.predecessors.filter((p) => reachable.has(p)),
      successors: b.successors.filter((s) => reachable.has(s)),
      instructions: [...b.instructions],
    }));

  // 2. Iteratively eliminate pure SSA definitions that have zero downstream uses
  let changed = true;
  while (changed) {
    changed = false;
    const usedRegs = new Set<string>();
    for (const b of liveBlocks) {
      for (const inst of b.instructions) {
        for (const op of inst.operands) {
          if (op.kind === 'ssa_ref' && typeof op.value === 'string') {
            usedRegs.add(op.value);
          }
        }
      }
    }

    liveBlocks = liveBlocks.map((b) => {
      const filtered = b.instructions.filter((inst) => {
        if (inst.hasSideEffects || isTerminator(inst.opcode)) return true;
        if (inst.dest && !usedRegs.has(inst.dest)) {
          changed = true;
          return false;
        }
        return true;
      });
      return { ...b, instructions: filtered };
    });
  }

  const instructionsAfter = liveBlocks.reduce((acc, b) => acc + b.instructions.length, 0);
  return {
    blocks: liveBlocks,
    report: {
      passName: 'DeadCodeEliminationPass',
      applied: true,
      instructionsBefore,
      instructionsAfter,
      constantsFolded: 0,
      deadOpsEliminated: Math.max(0, instructionsBefore - instructionsAfter),
      redundantOpsEliminated: 0,
      slotsAllocated: 0,
      durationMicros: Math.max(1, Math.round((performance.now() - start) * 1000)),
    },
  };
}

function runVirtualSlotAllocationPass(
  blocks: SsaBasicBlock[],
  targetArch: SupportedCpuArch
): {
  blocks: SsaBasicBlock[];
  report: SsaOptimizationPassReport;
} {
  const start = performance.now();
  const instructionsBefore = blocks.reduce((acc, b) => acc + b.instructions.length, 0);
  let scalarIdx = 0;
  let vectorIdx = 0;
  let handleIdx = 0;
  let payloadIdx = 0;

  const archPrefix =
    targetArch === 'arm64'
      ? 'a64'
      : targetArch === 'riscv64'
        ? 'rv64'
        : targetArch === 'loongarch64'
          ? 'la64'
          : 'x64';

  const outBlocks = blocks.map((b) => ({
    ...b,
    instructions: b.instructions.map((inst) => {
      if (!inst.dest) return inst;
      let allocatedSlot: string;
      if (inst.valueClass === 'vector') {
        allocatedSlot = `${archPrefix}:vreg${vectorIdx++}`;
      } else if (inst.valueClass === 'scalar') {
        allocatedSlot = `${archPrefix}:greg${scalarIdx++}`;
      } else if (inst.valueClass === 'memory') {
        allocatedSlot = `${archPrefix}:hreg${handleIdx++}`;
      } else {
        allocatedSlot = `${archPrefix}:slot${payloadIdx++}`;
      }
      return { ...inst, allocatedSlot };
    }),
  }));

  const slotsAllocated = scalarIdx + vectorIdx + handleIdx + payloadIdx;
  return {
    blocks: outBlocks,
    report: {
      passName: 'VirtualSlotAllocationPass',
      applied: true,
      instructionsBefore,
      instructionsAfter: instructionsBefore,
      constantsFolded: 0,
      deadOpsEliminated: 0,
      redundantOpsEliminated: 0,
      slotsAllocated,
      durationMicros: Math.max(1, Math.round((performance.now() - start) * 1000)),
    },
  };
}

/**
 * Independent SSA IR Verifier (FEXCore IRValidation.cpp analogue).
 * Validates:
 *  1. Single Static Assignment uniqueness (each %vN defined at most once)
 *  2. Definition-before-use / dominance across entry -> successor CFG
 *  3. Explicit bit-width & scalar/vector class consistency
 *  4. Valid basic block terminators & branch target references
 *  5. Program hash integrity & mandatory non-empty domain boundary tagging
 */
export function validateSsaProgram(program: UoicSsaProgram): SsaValidationReport {
  const errors: string[] = [];
  const warnings: string[] = [];

  let ssaUniqueDefsVerified = true;
  let dominanceVerified = true;
  let typeWidthIntegrityVerified = true;
  let domainBoundaryVerified = true;

  if (program.ssaVersion !== UOIC_SSA_VERSION) {
    errors.push(`Unsupported UOIC-SSA version "${program.ssaVersion}". Expected "${UOIC_SSA_VERSION}".`);
  }
  if (program.blocks.length === 0) {
    errors.push('SSA program contains zero basic blocks.');
  }

  const blockIds = new Set(program.blocks.map((b) => b.blockId));
  if (!blockIds.has(program.entryBlockId)) {
    errors.push(`Missing entry block "${program.entryBlockId}".`);
  }

  const definedRegs = new Map<string, { blockId: string; type: SsaValueType; bitWidth: number }>();
  let checkedInstructions = 0;

  for (const block of program.blocks) {
    if (block.instructions.length === 0) {
      errors.push(`Basic block "${block.blockId}" is empty and lacks a terminator.`);
      continue;
    }

    const lastInst = block.instructions[block.instructions.length - 1]!;
    if (!isTerminator(lastInst.opcode)) {
      errors.push(`Basic block "${block.blockId}" does not end with a valid terminator instruction (got "${lastInst.opcode}").`);
    }

    for (const succ of block.successors) {
      if (!blockIds.has(succ)) {
        errors.push(`Basic block "${block.blockId}" references unknown successor "${succ}".`);
      }
    }

    for (const inst of block.instructions) {
      checkedInstructions++;

      if (!inst.domain) {
        domainBoundaryVerified = false;
        errors.push(`Instruction "${inst.instId}" lacks an explicit TranslationDomain boundary.`);
      }

      // Check explicit type/bitWidth & scalar/vector class discipline
      const expectedWidth = bitWidthForType(inst.resultType);
      const expectedClass = classForType(inst.resultType);
      if (inst.resultBitWidth !== expectedWidth) {
        typeWidthIntegrityVerified = false;
        errors.push(
          `Instruction "${inst.instId}" resultBitWidth=${inst.resultBitWidth} does not match explicit width ${expectedWidth} for type "${inst.resultType}".`
        );
      }
      if (inst.valueClass !== 'control' && inst.valueClass !== expectedClass) {
        typeWidthIntegrityVerified = false;
        errors.push(
          `Instruction "${inst.instId}" valueClass="${inst.valueClass}" conflicts with resultType="${inst.resultType}" (expected "${expectedClass}").`
        );
      }

      // Check SSA operand references & dominance (entry block dominates all successors)
      for (const operand of inst.operands) {
        if (operand.kind === 'ssa_ref') {
          const refName = String(operand.value);
          const def = definedRegs.get(refName);
          if (!def) {
            dominanceVerified = false;
            errors.push(`Instruction "${inst.instId}" uses SSA value "${refName}" before its dominating definition.`);
          } else if (def.type !== operand.type) {
            typeWidthIntegrityVerified = false;
            errors.push(
              `Type mismatch on "${inst.instId}": operand "${refName}" expects "${operand.type}" but definition has "${def.type}".`
            );
          } else if (def.bitWidth !== operand.bitWidth) {
            typeWidthIntegrityVerified = false;
            errors.push(
              `Width mismatch on "${inst.instId}": operand "${refName}" expects ${operand.bitWidth}-bit but definition is ${def.bitWidth}-bit.`
            );
          }
        } else if (operand.kind === 'block_ref') {
          const targetBlk = String(operand.value);
          if (!blockIds.has(targetBlk)) {
            errors.push(`Instruction "${inst.instId}" branches to unknown basic block "${targetBlk}".`);
          }
        }
      }

      // Record SSA definition (uniqueness invariant)
      if (inst.dest) {
        if (definedRegs.has(inst.dest)) {
          ssaUniqueDefsVerified = false;
          errors.push(`SSA violation: virtual register "${inst.dest}" is defined more than once.`);
        } else {
          definedRegs.set(inst.dest, {
            blockId: block.blockId,
            type: inst.resultType,
            bitWidth: inst.resultBitWidth,
          });
        }
      }
    }
  }

  // Verify hash integrity against tampering
  const expectedHash = computeProgramHash(program.blocks, program.primaryDomain, program.targetArch);
  if (program.programHashSha256 !== expectedHash) {
    errors.push('SSA program SHA-256 integrity hash mismatch (IR may have been tampered after compilation).');
  }

  return {
    valid: errors.length === 0,
    checkedBlocks: program.blocks.length,
    checkedInstructions,
    ssaUniqueDefsVerified,
    dominanceVerified,
    typeWidthIntegrityVerified,
    domainBoundaryVerified,
    errors,
    warnings,
  };
}
