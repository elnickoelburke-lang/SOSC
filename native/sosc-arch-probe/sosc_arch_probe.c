/*
 * SoSC UMADE Native Architecture & ABI Probe (sosc-arch-probe)
 * Portable zero-dependency C99 utility compiled into genuine native binaries
 * for Linux (x86_64, aarch64), macOS (x86_64, arm64, Universal Mach-O),
 * and Windows (x86_64, ARM64).
 */
#include <stdio.h>
#include <stdint.h>

static const char *detect_os(void) {
#if defined(__ANDROID__)
    return "android";
#elif defined(_WIN32) || defined(_WIN64)
    return "windows";
#elif defined(__APPLE__) && defined(__MACH__)
    return "macos";
#elif defined(__linux__)
    return "linux";
#else
    return "unknown";
#endif
}

static const char *detect_arch(void) {
#if defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__arm__) || defined(_M_ARM)
    return "arm32";
#elif defined(__x86_64__) || defined(_M_X64)
    return "x86_64";
#elif defined(__i386__) || defined(_M_IX86)
    return "x86";
#elif defined(__riscv) && (__riscv_xlen == 64)
    return "riscv64";
#else
    return "unknown";
#endif
}

static const char *detect_abi(void) {
#if defined(__ANDROID__)
  #if defined(__aarch64__)
    return "arm64-v8a";
  #elif defined(__arm__)
    return "armeabi-v7a";
  #elif defined(__x86_64__)
    return "android-x86_64";
  #elif defined(__i386__)
    return "android-x86";
  #else
    return "unknown";
  #endif
#elif defined(_WIN64) || defined(_WIN32)
  #if defined(_M_ARM64) || defined(__aarch64__)
    return "win64-msvc-arm64";
  #elif defined(_M_X64) || defined(__x86_64__)
    return "win64-msvc-x64";
  #else
    return "win32-msvc-x86";
  #endif
#elif defined(__APPLE__) && defined(__MACH__)
  #if defined(__aarch64__)
    return "darwin-macho-arm64";
  #elif defined(__x86_64__)
    return "darwin-macho-x86_64";
  #else
    return "unknown";
  #endif
#elif defined(__linux__)
  #if defined(__aarch64__)
    return "linux-gnu-aapcs64";
  #elif defined(__x86_64__)
    return "linux-gnu-sysv-amd64";
  #elif defined(__arm__)
    return "linux-gnu-armhf";
  #else
    return "unknown";
  #endif
#else
    return "unknown";
#endif
}

static const char *detect_endianness(void) {
    uint16_t probe = 0x0102;
    const uint8_t *bytes = (const uint8_t *)&probe;
    return bytes[0] == 0x02 ? "LE" : "BE";
}

int main(void) {
    printf(
        "{\"component\":\"sosc-arch-probe\",\"version\":\"1.0.0\",\"os\":\"%s\",\"cpuArch\":\"%s\",\"abi\":\"%s\",\"wordSizeBits\":%d,\"endianness\":\"%s\"}\n",
        detect_os(),
        detect_arch(),
        detect_abi(),
        (int)(sizeof(void *) * 8),
        detect_endianness()
    );
    return 0;
}
