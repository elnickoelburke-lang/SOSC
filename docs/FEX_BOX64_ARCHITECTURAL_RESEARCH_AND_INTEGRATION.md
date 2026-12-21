# SoSC — FEX-Emu & Box64 Architectural Research, Consolidation Audit, and Integration Design

**Status:** Architectural Research Complete & Core Enhancements Implemented (Host-Verified on Linux; External ARM64/RISC-V/LoongArch/PLC/Mobile/Windows Physical Targets Explicitly Separated)  
**Scope:** Independent architectural study of `FEX-Emu/FEX` and `ptitSeb/box64`, source-code attribution & licence audit, comparative engineering matrix, SoSC subsystem consolidation mapping, and incremental enhancement of UOIC, UECL, and ARE without duplicating existing SoSC infrastructure.

---

## 1. Repository Licences & Attribution Audit

| Repository | Upstream URL | Licence | Reuse Strategy in SoSC |
| :--- | :--- | :--- | :--- |
| **FEX-Emu** | `https://github.com/FEX-Emu/FEX` | **MIT License** (`LICENSE`) | **Independent clean-room TypeScript implementation** of architectural concepts (SSA IR structure, explicit operand sizing, optimization PassManager, IR validation, thunk boundary contracts). Zero C++/assembly code copied from upstream. |
| **Box64** | `https://github.com/ptitSeb/box64` | **MIT License** (`LICENSE`) | **Independent clean-room TypeScript implementation** of architectural concepts (Dynablock translation cache with invalidation, native library wrapping/bridging, hierarchical `.box64rc`-style runtime compatibility profiles, interpreter fallback, multi-architecture feature adaptation). Zero C/assembly code copied from upstream. |

Both upstream projects are MIT-licensed. In accordance with SoSC engineering discipline, no external emulator binaries are bundled as shortcuts and no upstream C/C++ source code is pasted verbatim. Instead, each proven architectural principle is independently re-engineered in strongly typed TypeScript inside SoSC's existing operational intelligence subsystem (`src/core/operations/`).

---

## 2. FEX-Emu Architecture Analysis (`FEX-Emu/FEX`)

FEX-Emu is a high-performance user-mode x86/x86-64 binary translator targeting ARM64 Linux (and WoW64/ARM64EC Windows environments). Its core engine (`FEXCore`) uses a structured compiler pipeline rather than direct instruction-to-instruction lowering.

### 2.1 Primary Source-Code References Examined
| Subsystem | Upstream Source Path(s) | Architectural Function |
| :--- | :--- | :--- |
| **IR Specification** | `FEXCore/Source/Interface/IR/IR.json` | Declarative machine-readable specification of IR operations, operand classes, explicit sizes, SSA argument types, and code-generated `IREmitter` helpers. |
| **Frontend Decoder & Tables** | `FEXCore/Source/Interface/Core/X86Tables/` | Structured opcode lookup tables for legacy x86, 64-bit, SSE, and AVX/AVX2 extensions. |
| **Opcode-to-IR Dispatch** | `FEXCore/Source/Interface/Core/OpcodeDispatcher.cpp`, `.h` | Decodes guest instructions into typed SSA IR nodes, tracks local CPU flags, and separates scalar vs vector semantics. |
| **IR Validation** | `FEXCore/Source/Interface/IR/IRValidation.cpp` | Independent verifier enforcing SSA invariants (single definition, dominance of definitions over uses, type/width matching) before optimization and JIT emission. |
| **Optimization PassManager** | `FEXCore/Source/Interface/IR/Passes/` (`ConstProp.cpp`, `RedundantFlagCalculationElimination.cpp`, `DeadStoreElimination` / control-flow cleanups, `RegisterAllocationPass.cpp`) | Modular pass pipeline running constant propagation, redundant flag/computation elimination, dead operation cleanup, and host-aware virtual-to-physical register allocation. |
| **Host Feature Detection** | `FEXCore/Source/Interface/Core/HostFeatures.cpp` / `.h` | Probes live host CPU capabilities (e.g., SVE, AFP, LSE atomics, vector widths) so IR lowering and JIT codegen adapt safely without assuming unsupported extensions. |
| **JIT Execution Backend** | `FEXCore/Source/Interface/Core/JIT/Arm64/` (`Arm64JITCore`) | Translates optimized, register-allocated SSA IR into native AArch64 machine instructions. |
| **Runtime Dispatcher** | `FEXCore/Source/Interface/Core/Dispatcher/` | Bridges host execution context, guest register state, translated code cache entry/exit, and fault/signal transitions. |
| **Syscall Translation** | `FEXCore/Source/Interface/Core/Syscalls/` | Explicit guest-to-host system call marshalling, argument remapping, and `seccomp` interoperability—strictly separated from CPU instruction decoding. |
| **Library Thunking** | `ThunkLibs/`, `ThunkLibs/Generator/` | Parses C/C++ headers to generate guest-to-host 1:1 ABI thunks forwarding heavy native libraries (Vulkan, OpenGL, EGL, Wayland, etc.) directly to native host ARM64 libraries across the guest/host ABI boundary. |

### 2.2 Key Engineering Strengths Applicable to SoSC
1. **Typed, Explicitly Sized SSA IR (`IR.json` + `IRValidation`)**: Eliminates implicit side effects, enforces explicit scalar/vector and memory/syscall boundaries, and enables independent pre-execution verification.
2. **Composable Pre-Backend Optimization Passes**: Constant propagation, dead code elimination, redundant calculation elimination, and slot allocation run *once* on platform-independent IR before any backend lowers it.
3. **Explicit Syscall & Thunk ABI Boundaries**: Recognizes that CPU instruction translation alone cannot safely cross OS/library boundaries; explicit typed thunks are required.
4. **Host Feature Probing (`HostFeatures`)**: Prevents speculative use of missing hardware extensions.

---

## 3. Box64 Architecture Analysis (`ptitSeb/box64`)

Box64 is a lightweight, high-compatibility Linux userspace x86_64 emulator targeting **ARM64 (`arm64`)**, **RISC-V 64 (`rv64`)**, and **LoongArch 64 (`la64`)**. Rather than building a heavy full-SSA compiler IR, Box64 excels at fast direct dynamic recompilation, pervasive native library wrapping, multi-architecture portability, and fine-grained per-application runtime compatibility tuning.

### 3.1 Primary Source-Code References Examined
| Subsystem | Upstream Source Path(s) | Architectural Function |
| :--- | :--- | :--- |
| **Dynamic Block Manager** | `src/dynarec/dynablock.c` | Creates, indexes, caches, tracks dirty pages for self-modifying code, and invalidates compiled native `dynablock_s` units (`DBGetBlock`). |
| **Dynarec Core & Multi-Arch Backends** | `src/dynarec/dynarec_native.c`, `dynarec_arm64.c`, `dynarec_rv64.c`, `dynarec_la64.c` | Direct dynamic instruction translation into native ARM64, RISC-V 64, and LoongArch 64 machine code with architecture-specific extension guards and fast block chaining. |
| **Interpreter Fallback** | `src/emu/x64run.c` | Complete x86_64 instruction interpreter invoked when Dynarec is disabled or encounters an unsupported/edge-case opcode, ensuring reliability over silent corruption. |
| **Native Library Wrapping** | `src/wrapped/`, `src/librarian/library.c` | Intercepts guest shared library loads (`libc`, `libm`, `SDL2`, `GTK`, `OpenGL`, `Vulkan`) and resolves symbols directly to native host libraries whenever a wrapper exists. |
| **Guest-to-Host Function Bridges** | `src/tools/bridge.c` | Implements calling-convention bridges translating arguments, stack alignment, callbacks, and return values between guest code and native host library symbols. |
| **Hierarchical Runtime Profiles** | `src/tools/rcfile.c` (`/etc/box64.box64rc`, `~/.box64rc`) | Per-application, wildcard, and per-shared-object INI profiles configuring Dynarec aggressiveness (`BOX64_DYNAREC_SAFEFLAGS`, `BIGBLOCK`, `CALLRET`, `FORWARD`), CPU core limits (`BOX64_MAXCPU`), and library overrides. |
| **Signals & Exception Recovery** | `src/libtools/signals.c` | Translates host signals (`SIGSEGV`, `SIGILL`, `SIGALRM`) back into guest CPU context, detects writes to compiled code pages, and drives safe recovery/invalidation. |
| **Custom Memory Management** | `src/custommem.c` | Tracks memory protection flags (`PROT_READ/WRITE/EXEC`), page dirtiness, and address-space constraints to keep translated blocks coherent with memory mutations. |

### 3.2 Key Engineering Strengths Applicable to SoSC
1. **Dynablock Translation Cache & Invalidation**: Fast block lookup and deterministic invalidation when memory, permissions, or policies change drastically cuts repeated compilation overhead for autonomous routines.
2. **Native-First Wrapping & Bridges**: Preferring native host execution over unnecessary emulation eliminates translation tax wherever verified native interfaces exist.
3. **Multi-Architecture Backend Portability (`arm64`, `rv64`, `la64`)**: Proves that clean backend separation plus runtime CPU feature probing enables rapid portability across heterogeneous ISA families.
4. **Hierarchical Per-Target Runtime Compatibility Profiles (`box64rc`)**: Lets operators tune safety-vs-performance trade-offs (strict flag checking, cache toggle, fallback policy, concurrency/CPU caps) per device, architecture, or operation without code changes.
5. **Deterministic Interpreter Fallback**: Provides a safe, auditable fallback when a dynamic backend cannot handle an edge case—without ever escalating privilege or spoofing hardware.

---

## 4. Comparative Feature & Technique Matrix (FEX-Emu vs Box64 vs SoSC Combined)

| Engineering Dimension | FEX-Emu Approach | Box64 Approach | SoSC Consolidated Synthesis |
| :--- | :--- | :--- | :--- |
| **Intermediate Representation** | Typed, explicitly sized SSA IR (`IR.json`) with `IRValidation` | Direct opcode-to-native dynarec emission (lightweight per-block passes) | **Adopt FEX-style `UOIC-SSA v1.0.0`** embedded inside `UOIC-IR v1.0.0` for typed verification, scalar/vector separation, and domain isolation. |
| **Optimization Pipeline** | Multi-pass `PassManager` (ConstProp, Redundant Flag Elim, DCE, RegAlloc) | Local block optimizations (`SAFEFLAGS`, `BIGBLOCK`, `CALLRET`, `FORWARD`) | **Combine both**: FEX-style SSA optimization passes in UOIC + Box64-style safety-level knobs (`strict \| balanced \| aggressive`) per compatibility profile. |
| **Execution Caching** | JIT code cache + Dispatcher | `dynablock.c` block lookup, dirty-page tracking, invalidation | **Adopt Box64-style `TranslationBlockCache`** inside UECL with bounded LRU memory budgets and fail-closed invalidation on `SecurityEngine`/`DACP`/`SDIM`/profile changes. |
| **Native Interoperability** | `ThunkLibs` header-generated ABI thunks | `wrappedlibs` + `bridge.c` native library forwarding | **Unify in `NativeBridgeRegistry`**: Prefer verified native host/USIC pathways first; support typed guest-to-host bridges and **mixed native + translated execution** within one operation. |
| **Multi-Architecture Adaptation** | Primary ARM64 JIT + `HostFeatures` probing | `arm64`, `rv64`, `la64` backends + CPU feature guards | **Combine**: Live Linux `/proc/cpuinfo` & `os` feature detection (`inspectHostCpuFeatures`) + explicit architecture adaptation profiles for `x86_64`, `arm64`, `riscv64`, `loongarch64`. |
| **Fallback & Reliability** | Structured signal/dispatcher handling | Full `x64run.c` interpreter fallback + `signals.c` + `custommem.c` | **Multi-backend UECL dispatch**: `native-direct-forward` -> `dynamic-block-recompiler` / `static-ssa-compiler` / `protocol-frame-translator` -> `safe-interpreter-fallback` (strictly non-escalating & fail-closed). |
| **Runtime Configuration** | JSON config + env overrides | Hierarchical `box64rc` (`*` -> wildcard -> binary -> library) | **Adopt Box64-style `CompatibilityProfileManager`**: Precedence `global (*) < architecture < device/system < operation` persisted via `StorageAdapter`. |
| **Domain Scope** | x86/x86-64 usermode CPU + Linux/WoW64 syscalls & graphics thunks | x86_64 Linux usermode CPU + native `.so` wrapping | **Extend cleanly across 9 isolated domains** (`cpu_isa`, `os_syscall`, `application_api`, `native_abi_thunk`, `device_command`, `comm_protocol`, `hardware_interface`, `industrial_protocol`, `privileged_interface`) with explicit type-safe domain boundaries. |

---

## 5. SoSC Existing Implementation Mapping & Functional Overlap Report

To comply strictly with the **Architectural Consolidation Requirement** (zero duplicate registries, execution engines, arbitration systems, or competing Central Brains), every FEX/Box64 capability maps onto an existing SoSC subsystem:

| Proposed Capability | Existing SoSC Subsystem (Preserved & Extended) | Overlap / Duplication Audit | Action Taken |
| :--- | :--- | :--- | :--- |
| **Two-Layer Capability & Operation Catalogue** | `UniversalOperationCatalogue` (`src/core/operations/catalogue.ts`) + `CapabilityRegistry` + `MHCR` + `UDCR` | No new catalogue created. Existing Layer A/B operations already capture permissions, tiers, and provenance. | **Extend metadata** with translation domain tags & native bridge IDs. |
| **Typed SSA IR, Optimizer & Verifier** | `UniversalOperationCompiler` (`src/core/operations/uoic-compiler.ts`) | `UOIC-IR v1.0.0` existed as a flat instruction plan without SSA value graph or optimization passes. | **Add cohesive module `src/core/operations/ssa-ir.ts`** invoked directly by `UOIC.compile()` and `UOIC.validateIR()` (compile remains strictly side-effect-free). |
| **Pluggable Multi-Domain Backends** | `UOIC` (selection) + `UECL` (`src/core/operations/uecl-layer.ts`) + `UPF` + `CentralApplicationBrain` | Previously UECL switched inline on `executionMethod` without interchangeable backend strategies or mixed pathways. | **Add `src/core/operations/translation-backends.ts`** as UECL/UOIC backend strategy registry delegating actual execution to `CAB`, `UPF`, `PrivilegeExecutionRouter`, `SDIM`, and native host APIs. |
| **Dynablock Translation Cache** | `UECL` (`src/core/operations/uecl-layer.ts`) + `ARE` (`src/core/operations/are-engine.ts`) | Previously every Mode A / Mode B run recompiled from scratch. | **Add `TranslationBlockCache` in `src/core/operations/runtime-compat.ts`**, wired directly into `SecurityEngine`, `DACP`, `SDIM`, and device-disconnect invalidation hooks. |
| **Native Forwarding & Guest-to-Host Bridges** | `UECL` + `CommunicationBus` + `CentralApplicationBrain` | USIC connectors & live host inspectors already execute natively, but lacked a formal thunk/wrapper bridge registry & mixed-pathway reporting. | **Add `NativeBridgeRegistry` in `src/core/operations/runtime-compat.ts`** cataloging real native bridges vs unavailable host bridges honestly. |
| **Per-Target Runtime Compatibility Profiles** | `UECL` + `StorageAdapter` | No `box64rc`-style hierarchical compatibility override mechanism existed. | **Add `CompatibilityProfileManager` in `src/core/operations/runtime-compat.ts`**, persisted through existing `StorageAdapter`. |
| **Host CPU Feature & Arch Adaptation** | `UECL.inspectTargetEnvironment()` + `UDCR` + `WindowsHostAgentManager` | Previously reported `os.arch()` / `os.cpus().length` without real ISA extension flags (`/proc/cpuinfo`) or multi-arch adaptation metadata. | **Enhance `inspectTargetEnvironment()`** with live `inspectHostCpuFeatures()`. |
| **Adaptive Backend Selection in Routines** | `AutonomousRoutineEngine` (`src/core/operations/are-engine.ts`) + `SAIE` + `URAL` | ARE already handles Mode A, Mode B, DAGs, URAL contention, retries, and revocation interrupts. | **Extend ARE** to honour compatibility profiles, reuse valid dynablocks, record cache/backend telemetry, and adapt backend selection on fallback without ever bypassing URAL or escalating privileges. |
| **Benchmarks & Operator Visibility** | `src/server/api.ts` (`/api/v1/operations/*`) + `OperationalIntelligencePanel.tsx` | EAC panel already displays UOIC/UECL/ARE; lacked SSA IR inspector, cache stats, compatibility profiles, native bridges, and live benchmarks. | **Add `/api/v1/operations/compat/*` & `/benchmarks` routes** and extend `OperationalIntelligencePanel.tsx`. |

**Duplication Finding:** Zero duplicate capability registries, zero competing execution engines, zero second arbitration systems, and zero competing Central Brains are introduced. All state-changing execution remains strictly gated by `URAL`, `SecurityEngine`, `SDIM`, and `DACP`.

---

## 6. Nine-Domain Universal Translation Architecture

CPU ISA binary translation does **not** automatically grant OS syscall compatibility, driver/kernel interfaces, industrial protocol semantics, or privileged hardware access. SoSC maintains explicit, type-safe translation domain boundaries inside `UOIC-SSA` and `TranslationBackendRegistry`:

1. **`cpu_isa`** — Architecture-specific scalar/vector compute semantics (`x86_64`, `arm64`, `riscv64`, `loongarch64`) guarded by live CPU feature flags.
2. **`os_syscall`** — Host OS process/filesystem/telemetry interfaces (explicit `SyscallInvoke` SSA op; never conflated with raw CPU opcodes).
3. **`application_api`** — High-level application contracts routed through USIC & `CentralApplicationBrain`.
4. **`native_abi_thunk`** — Guest-to-host native library forwarding & marshalling boundaries (`NativeBridgeRegistry`).
5. **`device_command`** — Device-specific control commands discovered via `UDCR` / `MHCR`.
6. **`comm_protocol`** — Transport/session framing (TCP/UDP/MQTT/HTTP/Serial) mediated through `UPF`.
7. **`hardware_interface`** — Physical bus/peripheral access (USB/HID/I2C/SPI/GPIO/NFC/Smartcard) strictly requiring `physically_available` or `hardware_verified` provenance.
8. **`industrial_protocol`** — Deterministic industrial fieldbus/PLC framing (Modbus TCP, OPC-UA, CAN/CANopen) via `UPF`.
9. **`privileged_interface`** — Root/Admin/DeviceOwner/Knox/WHQL boundaries gated strictly by `PrivilegeExecutionRouter` (fail-closed when absent).

---

## 7. Prioritised Implementation Plan

1. **Priority 1 (Foundation — `src/core/operations/types.ts`, `ssa-ir.ts`)**: Typed `UOIC-SSA v1.0.0` graph with explicit operand widths, scalar/vector separation, explicit memory/syscall/bridge/protocol ops, `PassManager` (ConstProp, DCE, Redundant Op Elimination, Virtual Slot Allocation), and independent `validateSsaProgram()`.
2. **Priority 2 (Runtime Compatibility — `src/core/operations/runtime-compat.ts`)**: Live host CPU feature inspector, `TranslationBlockCache` (Box64 dynablock analogue with LRU + revocation/policy invalidation), `NativeBridgeRegistry` (FEX thunk / Box64 wrapped-lib analogue), and hierarchical `CompatibilityProfileManager` (`box64rc` analogue).
3. **Priority 3 (Multi-Domain Backends — `src/core/operations/translation-backends.ts`)**: 5 interchangeable translation backends (`native-direct-forward`, `static-ssa-compiler`, `dynamic-block-recompiler`, `protocol-frame-translator`, `safe-interpreter-fallback`) supporting mixed native + translated pathways.
4. **Priority 4 (UOIC, UECL & ARE Integration)**: Embed SSA IR compilation & validation into `UOIC`, wire cache + native bridges + compatibility profiles + mixed pathways + backend dispatch into `UECL`, and hook automatic cache invalidation into `SecurityEngine`, `DACP`, `SDIM`, and `ARE` disconnect/revocation paths.
5. **Priority 5 (Measurable Benchmarks — `src/core/operations/benchmarks.ts`)**: Real high-resolution latency, cache speedup, SSA optimization reduction, behavioral equivalence, and memory-delta benchmark harness.
6. **Priority 6 (REST API, EAC UI & Verification)**: Authenticated `/api/v1/operations/*` endpoints, EAC Operational Intelligence sub-views for SSA IR, Backends, Dynablock Cache, Native Bridges, Compatibility Profiles, and Live Benchmarks, plus full regression & new integration tests.

---

## 8. Honest Verification & Hardware Boundary Statement

- **Verified on this Linux host**: Full SSA IR generation/optimization/validation, multi-backend selection & behavioral equivalence, Dynablock translation caching & revocation-driven invalidation, live `/proc/cpuinfo` host feature inspection, native forwarding & mixed-pathway execution, hierarchical compatibility profile precedence & persistence, real `performance.now()` benchmarks, REST API auth gates, and full SoSC regression suite.
- **Not physically verified in this container (explicitly reported as `unavailable_on_host` / `declared` rather than simulated)**: Physical ARM64 / RISC-V 64 / LoongArch 64 native machine-code execution, physical Vulkan/OpenGL GPU thunking, live Siemens/Rockwell PLC wire communication, licensed Samsung Knox / Android Device Owner handsets, and Windows WHQL kernel drivers.
