<img width="740" height="478" alt="image" src="https://github.com/user-attachments/assets/4076effc-7174-427c-aa76-e70e7c20fc85" /><a href="https://fakecrime.bio/sh3d0w">  
<h1 align="center">
SilverPE
</h1>
</a>
<p align="center">
  <img src="594686325796437949-removebg-preview.png" alt="SilverPE" width="400">
</p>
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

It also explores two well-known process-injection techniques (**Process Herpaderping** and **Process Ghosting**), an optional **manual syscall path** (`--stealth`) with **ntdll unhooking** (`--Unhook`) and **indirect syscalls** (`--Indirect`), and **Process Parameter Poisoning** (`-p3`) — injecting null-free shellcode through `STARTUPINFO.lpReserved`.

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
- [x] **Ntdll Unhooking:** `--stealth --Unhook` restores `ntdll` `.text` from `\KnownDlls\ntdll.dll`.
- [x] **Indirect Syscalls:** `--stealth --Indirect` jumps through an `syscall; ret` gadget inside `ntdll`.
- [x] **Process Parameter Poisoning:** `-p3 <target.exe> <shellcode.bin>` (null-free shellcode via `lpReserved`).
- [x] **Win7 Fallback:** `--stealth` is detected and silently disabled on unsupported OS/builds.
- [x] **CLI:** `--help`, `--fighter`, `--x86`, `--x64`, `--herpaderp`, `--ghost`, `--stealth`, `--Unhook`, `--Indirect`, `-p3`.

> **Honest limitations:** `--stealth`, `--Unhook` and `--Indirect` bypass **user-mode `ntdll` inline hooks** only. The kernel still observes the syscall (ETW, kernel callbacks, page protections). `--herpaderp` and `--ghost` are blocked by kernel protection on Windows 10/11 22H2 and later. `-p3` bypasses `VirtualAllocEx`/`WriteProcessMemory` hooks but is still visible to kernel ETW-Ti. Use a VM.

---

##  How It Works

### 1. Manual Mapping (`--x64` / `--x86`)

```mermaid
flowchart TD
    A["[main.rs](#1-manual-mapping---x64----x86)"] --> B["[Parse Args](#1-manual-mapping---x64----x86)"]
    B --> C["[load_x86 / load_x64](#1-manual-mapping---x64----x86)"]
    C --> D["[VirtualAlloc RWX](#1-manual-mapping---x64----x86)"]
    D --> E["[Copy Headers + Sections](#1-manual-mapping---x64----x86)"]
    E --> F{"Delta != 0?"}
    F -->|yes| G["[Apply Relocations](#1-manual-mapping---x64----x86)"]
    F -->|no| H["[Skip Reloc](#1-manual-mapping---x64----x86)"]
    G --> I["[Resolve Imports](#1-manual-mapping---x64----x86)"]
    H --> I
    I --> J["[Resolve Forwarders](#1-manual-mapping---x64----x86)"]
    J --> K["[RtlAddFunctionTable](#1-manual-mapping---x64----x86)"]
    K --> L["[Run TLS Callbacks](#1-manual-mapping---x64----x86)"]
    L --> M["[CreateThread at OEP](#1-manual-mapping---x64----x86)"]
    M --> N["[WaitForSingleObject](#1-manual-mapping---x64----x86)"]
```

**What it does:** Loads a PE fully in memory and jumps to its entry point.

**How it does it:**
- `VirtualAlloc(size_of_image, PAGE_EXECUTE_READWRITE)` reserves one contiguous region.
- Headers copied at offset `0`, each section from `PointerToRawData` to `VirtualAddress`.
- If OS-chosen base ≠ `ImageBase`, `.reloc` is parsed and each fixup (type `0x3` HIGHLOW on x86, `0xA` DIR64 on x64) is patched with `delta = new_base - preferred_base`.
- Import directory walked: `LoadLibraryA(DLLName)` then `GetProcAddress` per thunk (name or ordinal), IAT slot patched.
- Export directory scanned: entries whose RVA falls inside the export section are forwarder strings, resolved with `LoadLibraryA` + `GetProcAddress`.
- `.pdata` registered with `RtlAddFunctionTable` (loaded dynamically from `kernel32.dll`, x64 only).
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

**What it does:** Creates a process from a temporary copy of the payload, then replaces the on-disk file with a legitimate binary before the first thread runs.

**How it does it:**
- Payload written to `%TEMP%\SPxxxx.tmp`, opened, `NtCreateSection` creates an image section.
- `NtCreateProcessEx` creates a process whose image is mapped from that section.
- The handle to the temp file is reused: `WriteFile` overwrites it with the target file's bytes, `FlushFileBuffers` and `SetEndOfFile` finalize.
- `init_params` builds `RTL_USER_PROCESS_PARAMETERS` for the target and patches `PEB->ProcessParameters`.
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

**What it does:** Spawns a process from a section backed by a file that no longer exists on disk.

**How it does it:**
- `NtOpenFile` opens the temp file with `DELETE` access.
- `NtSetInformationFile(FileDispositionInformation, DeleteFile = TRUE)` marks it delete-pending.
- `NtWriteFile` writes the payload into the delete-pending file.
- `NtCreateSection(SEC_IMAGE)` creates an image section from it.
- `NtClose` closes the file handle → file disappears from the namespace, section keeps pages alive.
- `NtCreateProcessEx(section)` creates a process backed by that section.
- `initialize_process_parms` writes a fake `RTL_USER_PROCESS_PARAMETERS` and patches `PEB->ProcessParameters`.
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
- `do_syscall6` executes `mov r10, rcx; mov eax, SSN; syscall`. Args 1–4 in `rcx, rdx, r8, r9`; args 5–6 in `xmm0/xmm1`.
- `nt_create_thread_ex` uses a stack-argument stub: `sub rsp, 0x40`, place args 5–11 at `[rsp+0x20]`…`[rsp+0x50]`, `syscall`, `add rsp, 0x40`.
- Everything else (imports, TLS, exception, forwarders) is unchanged.

---

### 5. Ntdll Unhooking (`--stealth --Unhook`)

```mermaid
flowchart TD
    A["[load_x64_stealth unhook=true](#5-ntdll-unhooking---stealth---unhook)"] --> B["[get_nt_open_section via GetProcAddress](#5-ntdll-unhooking---stealth---unhook)"]
    B --> C["[NtOpenSection KnownDlls/ntdll.dll](#5-ntdll-unhooking---stealth---unhook)"]
    C --> D["[NtMapViewOfSection clean copy](#5-ntdll-unhooking---stealth---unhook)"]
    D --> E["[GetModuleHandleA live ntdll](#5-ntdll-unhooking---stealth---unhook)"]
    E --> F["[get_text_bounds from clean copy](#5-ntdll-unhooking---stealth---unhook)"]
    F --> G["[NtProtectVirtualMemory live .text RWX](#5-ntdll-unhooking---stealth---unhook)"]
    G --> H["[copy clean .text over live](#5-ntdll-unhooking---stealth---unhook)"]
    H --> I["[NtProtectVirtualMemory live .text RX](#5-ntdll-unhooking---stealth---unhook)"]
    I --> J["[NtUnmapViewOfSection clean copy](#5-ntdll-unhooking---stealth---unhook)"]
    J --> K["[resolve_ssn now reads clean stubs](#5-ntdll-unhooking---stealth---unhook)"]
```

**What it does:** Restores `ntdll.dll`'s `.text` section to its original, unhooked state by copying bytes from the KnownDlls section, before any SSN is resolved.

**How it does it:**
- `NtOpenSection` (resolved dynamically via `GetProcAddress` because `ntapi` does not export it) opens `\KnownDlls\ntdll.dll`.
- `NtMapViewOfSection` maps a read-only clean copy of `ntdll`.
- `get_text_bounds` parses the clean copy's PE headers and finds the `.text` section (RVA and virtual size).
- `GetModuleHandleA("ntdll.dll")` returns the live base.
- `NtProtectVirtualMemory` flips the live `.text` to `PAGE_EXECUTE_READWRITE`.
- `copy_nonoverlapping` overwrites the live `.text` with the clean bytes.
- Protection restored to `PAGE_EXECUTE_READ`; clean copy unmapped.
- Subsequent `resolve_ssn` calls now read untampered stubs, so Hell's Gate succeeds instead of falling back to Halo's Gate.

**Honest limitations:** EDRs may flag "ntdll loaded outside System32" or "live ntdll .text overwritten". Sysmon Event ID 7 and 11 can catch it. `NtOpenSection` can itself be hooked by some EDRs; if it fails, the loader logs a warning and continues without unhooking.

---

### 6. Indirect Syscalls (`--stealth --Indirect`)

```mermaid
flowchart TD
    A["[load_x64_stealth indirect=true](#6-indirect-syscalls---stealth---indirect)"] --> B["[find_syscall_gadget](#6-indirect-syscalls---stealth---indirect)"]
    B --> C{"0F 05 C3 found in ntdll .text?"}
    C -->|yes| D["[gadget = address of syscall;ret](#6-indirect-syscalls---stealth---indirect)"]
    C -->|no| E["[log_warn, gadget = None](#6-indirect-syscalls---stealth---indirect)"]
    D --> F["[pass gadget to stubs](#6-indirect-syscalls---stealth---indirect)"]
    E --> F
    F --> G{"gadget is Some?"}
    G -->|yes| H["[mov r10, rcx; mov eax, SSN; call gadget](#6-indirect-syscalls---stealth---indirect)"]
    G -->|no| I["[mov r10, rcx; mov eax, SSN; syscall](#6-indirect-syscalls---stealth---indirect)"]
    H --> J["[return address points inside ntdll](#6-indirect-syscalls---stealth---indirect)"]
    I --> K["[return address points inside SilverPE](#6-indirect-syscalls---stealth---indirect)"]
```

**What it does:** Executes the `syscall` instruction from **inside `ntdll`** instead of from SilverPE's `.text`. The return address pushed on the stack now points into `ntdll`, so a user-mode stack walker sees a legitimate module.

**How it does it:**
- `find_syscall_gadget` walks `ntdll`'s `.text` and searches for the byte sequence `0F 05 C3` (`syscall; ret`).
- If found, the address is passed as `Option<usize>` to `nt_allocate_virtual_memory`, `nt_write_virtual_memory`, `nt_create_thread_ex`.
- Inside the stub, `Some(g)` path uses `call {gadget}` instead of `syscall`; `None` path falls back to `syscall`.
- Because `call` pushes a return address on the stack and the gadget's `ret` pops it, the stack walker sees `ntdll` as the caller.

**Honest limitations:** Kernel ETW-Ti still sees the syscall. The gadget only defeats user-mode stack walkers.

---

### 7. Process Parameter Poisoning (`-p3 <target.exe> <shellcode.bin>`)

```mermaid
flowchart TD
    A["[main.rs -p3](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"] --> B["[run_p3](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    B --> C["[Read null-free shellcode](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    C --> D["[Convert bytes to UTF-16 buffer](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    D --> E["[CreateProcessW CREATE_SUSPENDED with si.lpReserved = payload](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    E --> F["[Windows copies lpReserved into PEB->ProcessParameters->ShellInfo](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    F --> G["[NtQueryInformationProcess ProcessBasicInformation](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    G --> H["[NtReadVirtualMemory PEB](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    H --> I["[Read ProcessParameters at PEB+0x20](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    I --> J["[Read ShellInfo.Buffer at params+0x78](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    J --> K["[NtProtectVirtualMemory shellcode -> PAGE_EXECUTE_READ](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    K --> L["[GetThreadContext main thread](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    L --> M["[SetThreadContext RIP = ShellInfo.Buffer](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
    M --> N["[ResumeThread](#7-process-parameter-poisoning--p3-targetexe-shellcodebin)"]
```

**What it does:** Injects null-free shellcode into a sacrificial process **without calling `VirtualAllocEx`, `WriteProcessMemory` or `CreateRemoteThread`**. The shellcode rides inside `STARTUPINFO.lpReserved`, which Windows copies into the child's `PEB->ProcessParameters->ShellInfo` buffer.

**How it does it:**
- Shellcode is read from disk and converted to a `Vec<u16>` (each byte becomes a UTF-16 code unit). Double-null sequences are detected and warned about because `ShellInfo` is a `UNICODE_STRING`.
- `CreateProcessW` is called with `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT` and `si.lpReserved = payload_w.as_ptr()`.
- Windows copies `lpReserved` into the child's `RTL_USER_PROCESS_PARAMETERS->ShellInfo` (a `UNICODE_STRING`) at process creation.
- `NtQueryInformationProcess(ProcessBasicInformation)` returns the child's `PEB` address.
- `NtReadVirtualMemory` reads the child's `PEB`, then `ProcessParameters` (offset `0x20` on x64), then `ShellInfo.Buffer` (offset `0x78` on x64).
- `NtProtectVirtualMemory` flips the shellcode page to `PAGE_EXECUTE_READ`.
- `GetThreadContext`/`SetThreadContext` set `Rip = ShellInfo.Buffer`.
- `ResumeThread` starts the shellcode.

**Honest limitations:**
- Shellcode must be **null-free**. Any `\0\0` in the payload truncates the `UNICODE_STRING`.
- `ProcessParameters` and `ShellInfo` offsets (`0x20`, `0x78`) are Windows 10/11 x64 specific. Do not run on Win7 or x86.
- `NtProtectVirtualMemory` and `NtSetContextThread` are still visible to kernel ETW-Ti.
- `-p3` does **not** integrate with `--stealth`. It uses `ntapi` directly.
- SensePost reported P³ worked against four large EDRs in default configs, but that does not mean it bypasses kernel telemetry.

---

##  Installation & Usage

1. Clone the repository:
   ```sh
   git clone https://github.com/hvns1414/SilverPE
   ```
2. Build:
   ```
   .\build.bat
   ```
3. Run:
   ```
   cd mnt
   ```
4. Run (x64):
   ```
   .\SilverPE_x64.exe --x64 <path-to-pe>
   ```
5. Run (x86):
   ```
   .\SilverPE_x86.exe --x86 <path-to-pe>
   ```

### Additional modes

```
SilverPE_x64.exe --x64 <pe> --stealth
SilverPE_x64.exe --x64 <pe> --stealth --Unhook
SilverPE_x64.exe --x64 <pe> --stealth --Indirect
SilverPE_x64.exe --x64 <pe> --stealth --Unhook --Indirect
SilverPE_x64.exe --herpaderp <target.exe> <payload.exe>
SilverPE_x64.exe --ghost     <target.exe> <payload.exe>
SilverPE_x64.exe -p3         <target.exe> <shellcode.bin>
SilverPE_x64.exe --help
SilverPE_x64.exe --fighter
```

| Flag | What it does | Supported on |
|---|---|---|
| `--x86` | Manual-map a 32-bit PE | 32-bit process only |
| `--x64` | Manual-map a 64-bit PE | 64-bit process only |
| `--stealth` | Use direct syscalls (Hell's/Halo's Gate) | Win10/11 x64 + `--x64` |
| `--Unhook` | Restore `ntdll` `.text` from KnownDlls | Win10/11 x64 + `--stealth` |
| `--Indirect` | Route `syscall` through an `ntdll` gadget | Win10/11 x64 + `--stealth` |
| `--herpaderp` | Process Herpaderping | Win10/11 22H2+ blocks it |
| `--ghost` | Process Ghosting | Win10/11 22H2+ blocks it |
| `-p3` | Process Parameter Poisoning | Win10/11 x64, null-free shellcode |
| `--help` | Print usage | all |
| `--fighter` | Print ASCII art | all |

> **Warning:** `--herpaderp`, `--ghost` and `-p3` modify files, spawn processes and execute shellcode. Run them **only in a disposable VM with a snapshot**, and preferably with Defender real-time protection disabled.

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
<p align="center">
    <img src="err_file_not_file_found.png" width=800>
</p>
<p align="center">
    <img src="err_stealth_fallback.png" width=800>
</p>
<p align="center">
    <img src="err_wrong_arch.png" width=800>
</p>

##  License

MIT
