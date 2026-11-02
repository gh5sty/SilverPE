<a href="silverpe.gt.tc">  
<h1 align="center">
SilverPE
</h1>
</a>
<p align="center">
<strong>Minimal Windows PE Manual Loader implemented in Rust</strong>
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
- [x] **Process Herpaderping:** `--herpaderp <target.exe> <payload.exe>` (experimental — blocked on Win10/11 22H2+).
- [x] **Process Ghosting:** `--ghost <target.exe> <payload.exe>` (experimental — blocked on Win10/11 22H2+).
- [x] **Manual Syscall Path:** `--x64 <pe> --stealth` (Hell's Gate / Halo's Gate SSN resolver; Win10/11 x64 only).
- [x] **Win7 Fallback:** `--stealth` is detected and silently disabled on unsupported OS/builds (no crash).
- [x] **CLI:** `--help`, `--fighter`, `--x86`, `--x64`, `--herpaderp`, `--ghost`, `--stealth`.

> **Honest limitations:** `--stealth` bypasses user-mode `ntdll` inline hooks only. The kernel still observes the syscall (ETW, kernel callbacks, page protections). `--herpaderp` and `--ghost` are blocked by kernel protection on Windows 10/11 22H2 and later. Use a VM.

---

##  How It Works

### 1. Manual Mapping (default `--x64` / `--x86`)

```mermaid
flowchart TD
    A[main.rs] -->|parse args| B{flag?}
    B -->|--x86| C[load_x86]
    B -->|--x64| D[load_x64]
    C --> E[X86PeLoader::new]
    D --> F[X64PeLoader::new]
    E --> G[VirtualAlloc ImageSize PAGE_EXECUTE_READWRITE]
    F --> G
    G --> H[Copy headers]
    H --> I[Copy sections: raw -> VA]
    I --> J{Delta != 0?}
    J -->|yes| K[Apply base relocations]
    J -->|no| L[Skip reloc]
    K --> M[Resolve imports via LoadLibraryA + GetProcAddress]
    L --> M
    M --> N[dump_exports: resolve forwarders]
    N --> O[register_exception_table_x64 RtlAddFunctionTable]
    O --> P[run_tls_callbacks DLL_PROCESS_ATTACH]
    P --> Q[CreateThread at OEP]
    Q --> R[WaitForSingleObject]
What it does: Loads a PE fully in memory and jumps to its entry point.

How it does it:

VirtualAlloc(size_of_image, PAGE_EXECUTE_READWRITE) reserves one contiguous region.

Headers are copied at offset 0, each section is copied from PointerToRawData to VirtualAddress.

If the OS-chosen base differs from ImageBase, the .reloc table is parsed and each fixup (type 0x3 for x86 HIGHLOW, 0xA for x64 DIR64) is patched with delta = new_base - preferred_base.

The import directory is walked: LoadLibraryA(DLLName) then GetProcAddress for each thunk (by name or ordinal) and the IAT slot is patched.

The export directory is scanned: entries whose RVA falls inside the export section are forwarder strings ("DLL.Func"), resolved with LoadLibraryA + GetProcAddress.

.pdata (IMAGE_DIRECTORY_ENTRY_EXCEPTION) is registered with RtlAddFunctionTable (loaded dynamically from kernel32.dll, x64 only) so unwinding works.

If a TLS directory exists, each AddressOfCallbacks[i] is invoked with (base, DLL_PROCESS_ATTACH, NULL).

A thread is created at base + AddressOfEntryPoint and the loader waits for it.

2. Process Herpaderping (--herpaderp <target.exe> <payload.exe>)
flowchart TD
    A[main.rs --herpaderp] --> B[run_herpaderp]
    B --> C[Read payload bytes]
    C --> D[Create temp file via GetTempFileNameW]
    D --> E[Write payload to temp file]
    E --> F[CreateFileW on temp file]
    F --> G[NtCreateSection SEC_IMAGE]
    G --> H[NtCreateProcessEx from section]
    H --> I[Process created - image mapped from payload]
    I --> J[Overwrite temp file with target.exe bytes]
    J -->|FlushFileBuffers + SetEndOfFile| K[Disk image differs from memory image]
    K --> L[init_params: RtlCreateProcessParametersEx + PEB patch]
    L --> M[Compute OEP = ImageBase + AddressOfEntryPoint]
    M --> N[NtCreateThreadEx at OEP]
What it does: Creates a process from a temporary copy of the payload, then replaces the on-disk file with a legitimate binary before the first thread runs. A forensic tool that later opens the file on disk sees the legitimate binary, while the running process is still the payload.

How it does it:

Payload is written to %TEMP%\SPxxxx.tmp, opened, and NtCreateSection creates an image section from it.

NtCreateProcessEx creates a process whose image is mapped from that section — at this point the process is backed by the payload, but the file on disk is still the payload.

The handle to the temp file is reused: WriteFile overwrites it with the target file's bytes, FlushFileBuffers and SetEndOfFile finalize the replacement.

init_params builds RTL_USER_PROCESS_PARAMETERS for the target (so CommandLine, ImagePathName, CurrentDirectory look legitimate) and patches PEB->ProcessParameters in the remote process.

A thread is created at PEB->ImageBaseAddress + AddressOfEntryPoint.

Why it often fails on modern Windows: Windows 10/11 22H2+ kernel protection refuses NtCreateProcessEx from a section whose backing file was modified after mapping. Sysmon Event ID 25 (ProcessTampering) also flags the pattern.

3. Process Ghosting (--ghost <target.exe> <payload.exe>)
flowchart TD
    A[main.rs --ghost] --> B[run_ghost]
    B --> C[read_payload: CreateFileA + MapViewOfFile + VirtualAlloc]
    C --> D[Create temp path via GetTempPathA + GetTempFileNameA]
    D --> E[create_ghost_section]
    E --> F[NtOpenFile with DELETE]
    F --> G[NtSetInformationFile FileDispositionInformation DeleteFile=1]
    G --> H[File is now delete-pending]
    H --> I[NtWriteFile payload]
    I --> J[NtCreateSection SEC_IMAGE from delete-pending file]
    J --> K[NtClose file handle]
    K --> L[File disappears from disk, section persists]
    L --> M[NtCreateProcessEx from section]
    M --> N[initialize_process_parms: build fake RTL_USER_PROCESS_PARAMETERS]
    N --> O[fetch_entry_rva from payload]
    O --> P[NtCreateThreadEx at ImageBase + EntryRVA]
What it does: Spawns a process from a section backed by a file that no longer exists on disk. The process has no on-disk executable — forensic tools find nothing to hash.

How it does it:

NtOpenFile opens the temp file with DELETE access.

NtSetInformationFile(FileDispositionInformation, DeleteFile = TRUE) marks the file delete-pending. It stays readable/writable through the open handle but disappears from the namespace once the last handle closes.

NtWriteFile writes the payload into the delete-pending file.

NtCreateSection(SEC_IMAGE) creates an image section from the file. The section now holds the payload mapping.

NtClose closes the file handle → the file is gone from disk, but the section keeps the pages alive.

NtCreateProcessEx(section) creates a process backed by that section.

initialize_process_parms writes a fake RTL_USER_PROCESS_PARAMETERS into the target (so ImagePathName points to a legitimate binary that doesn't match memory) and patches PEB->ProcessParameters.

A thread is created at ImageBase + AddressOfEntryPoint.

Why it often fails on modern Windows: Same kernel protection as Herpaderping. Sysmon flags Image is locked for access and deleted-within-seconds-of-startup patterns.

4. Stealth Syscall Path (--x64 <pe> --stealth)
flowchart TD
    A[main.rs --x64 ... --stealth] --> B{stealth_supported?}
    B -->|no / Win7 / x86| C[log_warn + load_x64]
    B -->|yes| D[load_x64_stealth]
    D --> E[resolve_ssn NtAllocateVirtualMemory]
    E --> F{stub clean?}
    F -->|4C 8B D1 B8| G[Hell's Gate: read SSN at +4]
    F -->|E9 jmp| H[Halo's Gate: scan +-32*n neighbours]
    F -->|neither| I[return None -> abort]
    G --> J[do_syscall mov r10,rcx; mov eax,SSN; syscall]
    H --> J
    J --> K[NtAllocateVirtualMemory]
    K --> L[NtWriteVirtualMemory headers]
    L --> M[NtWriteVirtualMemory each section]
    M --> N[Relocations in-place]
    N --> O[Imports via LoadLibraryA]
    O --> P[dump_exports + exception + TLS]
    P --> Q[resolve_ssn NtCreateThreadEx]
    Q --> R[do_syscall with stack args]
    R --> S[NtCreateThreadEx]
    S --> T[WaitForSingleObject]
What it does: Replaces VirtualAlloc and CreateThread with direct syscall instructions, skipping the ntdll user-mode stub so inline hooks installed by EDRs are not executed.

How it does it:

resolve_ssn reads the first bytes of ntdll!NtXxx. The standard prologue on x64 is 4C 8B D1 B8 <SSN>. If that pattern is present, the SSN is read directly (Hell's Gate).

If the first byte is 0xE9 (a jmp hook), halo_gate scans ±32·n bytes for a clean 4C 8B D1 B8 stub and reconstructs the SSN from the neighbour (Halo's Gate).

do_syscall executes mov r10, rcx; mov eax, SSN; syscall. Args 1–4 go in rcx, rdx, r8, r9; args 5–6 are passed in xmm0/xmm1 for the 6-arg helper.

nt_create_thread_ex uses a stack-argument stub: sub rsp, 0x40, place args 5–11 at [rsp+0x20]…[rsp+0x50], syscall, add rsp, 0x40.

Everything else (imports, TLS, exception, forwarders) is unchanged — those still go through LoadLibraryA / GetProcAddress / RtlAddFunctionTable.

Honest limitations:

Only the user-mode inline hook layer is bypassed. The kernel still sees the syscall through ETW (Microsoft-Windows-Threat-Intelligence), kernel callbacks, and page-protection bookkeeping.

PAGE_EXECUTE_READWRITE is still visible to the kernel as a suspicious allocation. A real hardening step is RW → RX (NtProtectVirtualMemory) and should be added before calling this "stealth".

Halo's Gate is a best-effort estimate. On some ntdll builds the SSNs of neighbours are not contiguous, and the resolver returns a wrong SSN → STATUS_INVALID_PARAMETER.

The NtCreateThreadEx stub currently drops MaximumStackSize and AttributeList. Most callers pass 0 for both, but full ABI compatibility requires sub rsp, 0x58 and passing all 11 arguments.

--stealth is supported only for --x64. It is ignored (with a warning) for --herpaderp and --ghost.

Installation & Usage
Clone the repository:

sh
git clone https://github.com/hvns1414/SilverPE
Install dependencies / build:

text
.\buils.bat
Run 1:

text
cd mnt
Run 2 (x64):

text
.\SilverPE_x64.exe --x64 <path-to-pe>
Run 2 (x86):

text
.\SilverPE_x86.exe --x86 <path-to-pe>
Additional modes
text
SilverPE_x64.exe --x64 <pe> --stealth
SilverPE_x64.exe --herpaderp <target.exe> <payload.exe>
SilverPE_x64.exe --ghost     <target.exe> <payload.exe>
SilverPE_x64.exe --help
SilverPE_x64.exe --fighter
Flag	What it does	Supported on
--x86	Manual-map a 32-bit PE	32-bit process only
--x64	Manual-map a 64-bit PE	64-bit process only
--stealth	Use direct syscalls (Hell's/Halo's Gate)	Win10/11 x64 + --x64
--herpaderp	Process Herpaderping	Win10/11 22H2+ blocks it
--ghost	Process Ghosting	Win10/11 22H2+ blocks it
--help	Print usage	all
--fighter	Print ASCII art	all
Warning: --herpaderp and --ghost modify files on disk and spawn processes. Run them only in a disposable VM with a snapshot, and preferably with Defender real-time protection disabled so the techniques aren't terminated by AMSI/ETW before you can observe them.

Demo (Running mimikatz)
<p align="center"> <img src="1.PNG" width=800> </p> <p align="center"> <img src="3.PNG" width=800> </p>
Errors
<p align="center"> <img src="2.PNG" width=800> </p>
License
MIT
