<a href="https://fakecrime.bio/sh3d0w ">  



<h1 align="center">
SilverPE
</h1>
<p align="center">
  <img src="594686325796437949-removebg-preview.png" alt="SilverPE" width="400">
</p>
</a>
<p align="center">
<strong>Windows PE Manual Loader implemented in Rust</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Language-Rust-orange.svg" alt="Rust">
  <img src="https://img.shields.io/badge/Platform-Windows-blue.svg" alt="Windows">
  <img src="https://img.shields.io/badge/Arch-x86%20%2F%20x64-red.svg" alt="Architecture">
  <img src="https://img.shields.io/github/stars/hvns1414/SilverPE?style=flat-square" alt="Stars">
  <img src="https://img.shields.io/badge/license-MIT-green">
</p>

---

##  Overview

**SilverPE** is a high-performance, minimal Windows Portable Executable (PE) manual loader. This project explores the inner workings of the Windows OS by reimplementing the manual mapping process—originally developed in C#—using the memory safety and low-level power of **Rust**.

The primary goal is to demonstrate how a PE file can be loaded and executed entirely from memory without relying on the standard Windows loader (`LdrLoadDll`).

It also explores two well-known process-injection techniques (**Process Herpaderping** and **Process Ghosting**) and an optional **manual syscall path** (`--stealth`) that bypasses user-mode `ntdll` hooks by resolving SSNs at runtime (Hell's Gate / Halo's Gate).

##  Features

- [x] **Manual Mapping:** Complete implementation of PE loading logic.
- [x] **Architecture Support:** Handles both `x86` and `x64` PE files.
- [x] **Memory Execution:** Executes payloads directly from memory.
- [x] **Base Relocations:** Corrects image base offsets dynamically.
- [x] **Import Resolution:** Manually resolves IAT using `LoadLibrary` and `GetProcAddress`.
- [x] **Section Management:** Maps PE sections with correct memory protections.
- [x] **TLS Callbacks:** Invokes `IMAGE_TLS_DIRECTORY.AddressOfCallbacks` before OEP (x86/x64).
- [x] **Export Forwarder Resolution:** Resolves forwarded exports (`DLL.Func` / `DLL.#Ordinal`).
- [x] **x64 Exception Table:** Registers `RUNTIME_FUNCTION` entries via `RtlAddFunctionTable`.
- [x] **Process Herpaderping:** `--herpaderp <target.exe> <payload.exe>` (experimental).
- [x] **Process Ghosting:** `--ghost <target.exe> <payload.exe>` (experimental).
- [x] **Manual Syscall Path:** `--x64 <pe> --stealth` (Hell's Gate / Halo's Gate; Win10/11 x64 only).
- [x] **Win7 Fallback:** `--stealth` is detected and silently disabled on unsupported OS/builds.
- [x] **CLI:** `--help`, `--fighter`, `--x86`, `--x64`, `--herpaderp`, `--ghost`, `--stealth`.

> **Honest limitations:** `--stealth` bypasses user-mode `ntdll` inline hooks only. The kernel still observes the syscall (ETW, kernel callbacks, page protections). `--herpaderp` and `--ghost` are blocked by kernel protection on Windows 10/11 22H2 and later. Use a VM.

---

##  How It Works

### 1. Manual Mapping (`--x64` / `--x86`)

```mermaid
flowchart TD
    A["[main.rs](#1-manual-mapping)"] --> B["[Parse Args](#1-manual-mapping)"]
    B --> C["[load_x86 / load_x64](#1-manual-mapping)"]
    C --> D["[VirtualAlloc RWX](#1-manual-mapping)"]
    D --> E["[Copy Headers + Sections](#1-manual-mapping)"]
    E --> F{"Delta != 0?"}
    F -->|yes| G["[Apply Relocations](#1-manual-mapping)"]
    F -->|no| H["[Skip Reloc](#1-manual-mapping)"]
    G --> I["[Resolve Imports](#1-manual-mapping)"]
    H --> I
    I --> J["[Resolve Forwarders](#1-manual-mapping)"]
    J --> K["[RtlAddFunctionTable](#1-manual-mapping)"]
    K --> L["[Run TLS Callbacks](#1-manual-mapping)"]
    L --> M["[CreateThread at OEP](#1-manual-mapping)"]
    M --> N["[WaitForSingleObject](#1-manual-mapping)"]
```

**What it does:** Loads a PE fully in memory and jumps to its entry point.

**How it does it:**
- `VirtualAlloc(size_of_image, PAGE_EXECUTE_READWRITE)` reserves one contiguous region.
- Headers copied at offset `0`, each section from `PointerToRawData` to `VirtualAddress`.
- If OS-chosen base ≠ `ImageBase`, `.reloc` is parsed and each fixup (type `0x3` HIGHLOW on x86, `0xA` DIR64 on x64) is patched with `delta = new_base - preferred_base`.
- Import directory walked: `LoadLibraryA(DLLName)` then `GetProcAddress` per thunk (name or ordinal), IAT slot patched.
- Export directory scanned: entries whose RVA falls inside the export section are forwarder strings (`"DLL.Func"`), resolved with `LoadLibraryA` + `GetProcAddress`.
- `.pdata` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION`) registered with `RtlAddFunctionTable` (loaded dynamically from `kernel32.dll`, x64 only).
- TLS directory walked, each `AddressOfCallbacks[i]` invoked with `(base, DLL_PROCESS_ATTACH, NULL)`.
- A thread is created at `base + AddressOfEntryPoint` and the loader waits for it.

---

### 2. Process Herpaderping (`--herpaderp <target.exe> <payload.exe>`)

```mermaid
flowchart TD
    A["[main.rs --herpaderp](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"] --> B["[Read Payload](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    B --> C["[GetTempFileNameW](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    C --> D["[Write Payload to Temp](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    D --> E["[CreateFileW](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    E --> F["[NtCreateSection SEC_IMAGE](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    F --> G["[NtCreateProcessEx](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    G --> H["[Overwrite Temp with target.exe](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    H --> I["[FlushFileBuffers + SetEndOfFile](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    I --> J["[init_params + PEB Patch](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
    J --> K["[NtCreateThreadEx at OEP](#2-process-herpaderping---herpaderp-targetexe-payloadexe)"]
```

**What it does:** Creates a process from a temporary copy of the payload, then replaces the on-disk file with a legitimate binary before the first thread runs. A forensic tool that opens the file on disk sees the legitimate binary, while the running process is still the payload.

**How it does it:**
- Payload written to `%TEMP%\SPxxxx.tmp`, opened, `NtCreateSection` creates an image section.
- `NtCreateProcessEx` creates a process whose image is mapped from that section.
- The handle to the temp file is reused: `WriteFile` overwrites it with the target file's bytes, `FlushFileBuffers` and `SetEndOfFile` finalize.
- `init_params` builds `RTL_USER_PROCESS_PARAMETERS` for the target and patches `PEB->ProcessParameters` in the remote process.
- A thread is created at `PEB->ImageBaseAddress + AddressOfEntryPoint`.

**Why it often fails on modern Windows:** Windows 10/11 22H2+ kernel protection refuses `NtCreateProcessEx` from a section whose backing file was modified after mapping. Sysmon Event ID 25 (`ProcessTampering`) also flags the pattern.

---

### 3. Process Ghosting (`--ghost <target.exe> <payload.exe>`)

```mermaid
flowchart TD
    A["[main.rs --ghost](#3-process-ghosting---ghost-targetexe-payloadexe)"] --> B["[read_payload](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    B --> C["[GetTempPathA + GetTempFileNameA](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    C --> D["[NtOpenFile DELETE](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    D --> E["[NtSetInformationFile DeleteFile=1](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    E --> F["[File is delete-pending](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    F --> G["[NtWriteFile payload](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    G --> H["[NtCreateSection SEC_IMAGE](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    H --> I["[NtClose file handle](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    I --> J["[File gone from disk, section persists](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    J --> K["[NtCreateProcessEx from section](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    K --> L["[initialize_process_parms](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    L --> M["[fetch_entry_rva](#3-process-ghosting---ghost-targetexe-payloadexe)"]
    M --> N["[NtCreateThreadEx at OEP](#3-process-ghosting---ghost-targetexe-payloadexe)"]
```

**What it does:** Spawns a process from a section backed by a file that no longer exists on disk. The process has no on-disk executable — forensic tools find nothing to hash.

**How it does it:**
- `NtOpenFile` opens the temp file with `DELETE` access.
- `NtSetInformationFile(FileDispositionInformation, DeleteFile = TRUE)` marks it delete-pending.
- `NtWriteFile` writes the payload into the delete-pending file.
- `NtCreateSection(SEC_IMAGE)` creates an image section from it.
- `NtClose` closes the file handle → file disappears from the namespace, section keeps pages alive.
- `NtCreateProcessEx(section)` creates a process backed by that section.
- `initialize_process_parms` writes a fake `RTL_USER_PROCESS_PARAMETERS` into the target and patches `PEB->ProcessParameters`.
- A thread is created at `ImageBase + AddressOfEntryPoint`.

**Why it often fails on modern Windows:** Same kernel protection as Herpaderping. Sysmon flags `Image is locked for access` and deleted-within-seconds-of-startup patterns.

---

### 4. Stealth Syscall Path (`--x64 <pe> --stealth`)

```mermaid
flowchart TD
    A["[main.rs --stealth](#4-stealth-syscall-path---x64-pe---stealth)"] --> B{"[stealth_supported?](#4-stealth-syscall-path---x64-pe---stealth)"}
    B -->|no / Win7 / x86| C["[log_warn + load_x64](#4-stealth-syscall-path---x64-pe---stealth)"]
    B -->|yes| D["[load_x64_stealth](#4-stealth-syscall-path---x64-pe---stealth)"]
    D --> E["[resolve_ssn NtAllocateVirtualMemory](#4-stealth-syscall-path---x64-pe---stealth)"]
    E --> F{"[stub clean?](#4-stealth-syscall-path---x64-pe---stealth)"}
    F -->|4C 8B D1 B8| G["[Hell's Gate](#4-stealth-syscall-path---x64-pe---stealth)"]
    F -->|E9 jmp| H["[Halo's Gate](#4-stealth-syscall-path---x64-pe---stealth)"]
    F -->|neither| I["[abort](#4-stealth-syscall-path---x64-pe---stealth)"]
    G --> J["[do_syscall](#4-stealth-syscall-path---x64-pe---stealth)"]
    H --> J
    J --> K["[NtAllocateVirtualMemory](#4-stealth-syscall-path---x64-pe---stealth)"]
    K --> L["[NtWriteVirtualMemory](#4-stealth-syscall-path---x64-pe---stealth)"]
    L --> M["[Relocations in-place](#4-stealth-syscall-path---x64-pe---stealth)"]
    M --> N["[Imports via LoadLibraryA](#4-stealth-syscall-path---x64-pe---stealth)"]
    N --> O["[TLS + Exception + Forwarders](#4-stealth-syscall-path---x64-pe---stealth)"]
    O --> P["[NtCreateThreadEx syscall](#4-stealth-syscall-path---x64-pe---stealth)"]
    P --> Q["[WaitForSingleObject](#4-stealth-syscall-path---x64-pe---stealth)"]
```

**What it does:** Replaces `VirtualAlloc` and `CreateThread` with direct `syscall` instructions, skipping the `ntdll` user-mode stub so inline hooks installed by EDRs are not executed.

**How it does it:**
- `resolve_ssn` reads the first bytes of `ntdll!NtXxx`. Standard x64 prologue is `4C 8B D1 B8 <SSN>`. If present, SSN read directly (**Hell's Gate**).
- If first byte is `0xE9` (a `jmp` hook), `halo_gate` scans `±32·n` bytes for a clean `4C 8B D1 B8` stub and reconstructs the SSN from the neighbour (**Halo's Gate**).
- `do_syscall` executes `mov r10, rcx; mov eax, SSN; syscall`. Args 1–4 in `rcx, rdx, r8, r9`; args 5–6 in `xmm0/xmm1` for the 6-arg helper.
- `nt_create_thread_ex` uses a stack-argument stub: `sub rsp, 0x40`, place args 5–11 at `[rsp+0x20]`…`[rsp+0x50]`, `syscall`, `add rsp, 0x40`.
- Everything else (imports, TLS, exception, forwarders) is unchanged — those still go through `LoadLibraryA` / `GetProcAddress` / `RtlAddFunctionTable`.

**Honest limitations:**
- Only the **user-mode inline hook** layer is bypassed. The kernel still sees the syscall through ETW (`Microsoft-Windows-Threat-Intelligence`), kernel callbacks, and page-protection bookkeeping.
- `PAGE_EXECUTE_READWRITE` is still visible to the kernel as a suspicious allocation. A real hardening step is RW → RX (`NtProtectVirtualMemory`).
- `Halo's Gate` is best-effort. On some ntdll builds the SSNs of neighbours are not contiguous and the resolver returns a wrong SSN → `STATUS_INVALID_PARAMETER`.
- The `NtCreateThreadEx` stub currently drops `MaximumStackSize` and `AttributeList`. Full ABI compatibility requires `sub rsp, 0x58` and all 11 args.
- `--stealth` is supported only for `--x64`. Ignored (with a warning) for `--herpaderp` and `--ghost`.

---

##  Installation & Usage

1. Clone the repository:
   ```sh
   git clone https://github.com/hvns1414/SilverPE
   ```
2. Install dependencies / build:
   ```
   .\buils.ps1
   ```
3. Run 1:
   ```
   cd mnt
   ```
4. Run 2 (x64):
   ```
   .\SilverPE_x64.exe --x64 <path-to-pe>
   ```
5. Run 2 (x86):
   ```
   .\SilverPE_x86.exe --x86 <path-to-pe>
   ```

### Additional modes

```
SilverPE_x64.exe --x64 <pe> --stealth
SilverPE_x64.exe --herpaderp <target.exe> <payload.exe>
SilverPE_x64.exe --ghost     <target.exe> <payload.exe>
SilverPE_x64.exe --help
SilverPE_x64.exe --fighter
```

| Flag | What it does | Supported on |
|---|---|---|
| `--x86` | Manual-map a 32-bit PE | 32-bit process only |
| `--x64` | Manual-map a 64-bit PE | 64-bit process only |
| `--stealth` | Use direct syscalls (Hell's/Halo's Gate) | Win10/11 x64 + `--x64` |
| `--herpaderp` | Process Herpaderping | Win10/11 22H2+ blocks it |
| `--ghost` | Process Ghosting | Win10/11 22H2+ blocks it |
| `--help` | Print usage | all |
| `--fighter` | Print ASCII art | all |

> **Warning:** `--herpaderp` and `--ghost` modify files on disk and spawn processes. Run them **only in a disposable VM with a snapshot**, and preferably with Defender real-time protection disabled.

##  Demo (Running mimikatz)

<p align="center">
    <img src="1.PNG" width=800>
</p>
<p align="center">
    <img src="3.PNG" width=800>
</p>

##  Errors

<p align="center">
    <img src="2.PNG" width=800>
</p>

##  License

MIT
