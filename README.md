# Override

> **Override** — Binary exploitation & reverse engineering wargame.
> Sequel to [Rainfall](https://github.com/mkatfi/), pushing further into memory corruption, dynamic linking internals, and shellcode crafting.

<p align="center">
  <img alt="difficulty" src="https://img.shields.io/badge/difficulty-hard-red">
  <img alt="topic" src="https://img.shields.io/badge/topic-binary%20exploitation-blueviolet">
  <img alt="platform" src="https://img.shields.io/badge/platform-x86%2032--bit-informational">
  <img alt="status" src="https://img.shields.io/badge/status-completed-success">
</p>

---

## Table of Contents

- [About](#about)
- [Objective](#objective)
- [Environment Setup](#environment-setup)
- [Levels](#levels)
- [Methodology](#methodology)
- [Resources](#resources)
- [GDB Cheat Sheet](#gdb-cheat-sheet)
- [Write-ups](#write-ups)
- [Disclaimer](#disclaimer)

---

## About

**Override** is a bootable ISO wargame built around a series of protected Linux binaries (`level00` → `level09`). Each level embeds a distinct vulnerability class or protection mechanism, and progressing requires:

1. Locating the flaw in the binary through static/dynamic analysis.
2. Building an exploit (locally, and/or rebuilding a patched/working binary) to trigger the intended behavior.
3. Reading the next level's password/flag from its environment or output, granting access to the next user.

Where Rainfall focused on fundamentals of memory corruption, Override raises the bar with GOT overwrites, environment-assisted shellcode execution, and binaries that require rebuilding or patching rather than a single straightforward exploit.

## Objective

For each level, the goal is to escalate from the current user to the next by exploiting a specific weakness in a provided SUID/protected binary, ultimately recovering that level's flag.

| N°    | Name                        | Topic                                          | Flag                                     |
|:-----:|-----------------------------|------------------------------------------------|------------------------------------------|
| Flag0 | just comparing numbers      | Basic logic / integer comparison               | level00                                  |
| Flag1 | shellcode                   | Custom shellcode injection                     | uSq2ehEGT6c9S24zbshexZQBXUGrncxn5sD5QfGL |
| Flag2 | GOT                         | Global Offset Table overwrite                  | PwBLgNa8p8MTKW57S7zxVAQCxnCpV8JqTTs9XEBv |
| Flag3 | debug logic                 | Debugger-aware / anti-debug logic              | Hh74RPnuQ9sa5JAEXgNWCqz7sXGnh5J5M9KfPg3H |
| Flag4 | buffer overflow             | Classic stack-based buffer overflow            | kgv3tkEb9h2mLkRsPkXRfc2mHbjMxQzvb2FrgKkf |
| Flag5 | got + shell env             | GOT hijack combined with environment variables | 3v8QLcN5SAhPaZZfEasfmXdwyR59ktDEMAwHF3aN |
| Flag6 | decode serial hashing algo  | decode serial hashing algo                     | h4GtNnaMs2kZFN92ymTr2DcJHAzMfzLW25Ep59mq |
| Flag7 | intiger overflow            | intiger overflow                               | GbcPDRgsFK77LNnnuh7QyFYA2942Gp8yKj9KrWD8 |
| Flag8 | symbol                      | symbol                                         | 7WJ6jFBzrcjEYXudxnM3kdW7n3qyxR6tk2xGrkSC |
| Flag9 | buffer overflow	            | buffer overflow	                               | fjAwpJNs2vvkFLRebEvAQ2hFZ4uQBWfHRsP62d8S |
| end   |_____________________________| ______________________________________________ | j4AunAPDXaJxxWjYEUxpanmvSgRDV3tpA5BEaBuE |


> Flags are intentionally **not reproduced** in this README — see [Write-ups](#write-ups) for detailed solutions per level.

## Environment Setup

1. Download the ISO: [`OverRide.iso`](https://cdn.intra.42.fr/isos/OverRide.iso)
2. Boot it in a VM (VirtualBox, VMware, QEMU, etc.) — 32-bit x86 target.
3. Log in as `level00` (default credentials are provided at first boot / in the ISO documentation).
4. Binaries for each level typically live in `/home/user/levelXX` or `/levelXX`, owned by `levelXX+1` with the SUID bit set.

Recommended local tooling:

```bash
sudo apt install gdb gcc gcc-multilib nasm python3 objdump binutils
```

## Levels

| Level | Binary | Vulnerability Class  | Key Skill |
|:-----:|--------|----------------------|-----------|
| `level00` | comparison logic | Signed/unsigned integer comparison flaw | Reading assembly conditionals |
| `level01` | shellcode | Missing input sanitization → arbitrary code execution | Writing raw shellcode |
| `level02` | GOT | Format string / write primitive → GOT overwrite | Dynamic linking internals |
| `level03` | debug logic | Anti-debug / ptrace check bypass | Debugger detection & evasion |
| `level04` | buffer overflow | Stack-based buffer overflow, no protections | Return address control |
| `level05` | got + shell env | GOT overwrite chained with environment variable shellcode | Combined exploitation |

Each level's binary should be disassembled and traced under GDB before attempting exploitation — see the [Methodology](#methodology) section.

## Methodology

A consistent approach used throughout this project:

1. **Static analysis** — `file`, `checksec`, `objdump -d`, `strings` to identify protections (NX, ASLR, canaries, RELRO) and obvious logic.
2. **Dynamic analysis** — step through execution in GDB, inspect registers, stack, and the GOT at each breakpoint.
3. **Offset discovery** — use a cyclic pattern (see [Buffer Overflow Pattern Generator][offset-tool]) to find exact overflow offsets.
4. **Exploit development** — craft the payload (shellcode, return address, GOT pointer, etc.) in Python or raw bytes.
5. **Validation** — test locally, then against the target binary to confirm the flag/shell is obtained.
6. **Rebuild/patch** — where required, rebuild the binary with the corrected/exploited behavior rather than relying solely on runtime injection.

[offset-tool]: https://wiremask.eu/tools/buffer-overflow-pattern-generator/

## Resources

| Subject | Link |
|:-------:|------|
| How the stack works | [hackndo — Stack Introduction](https://beta.hackndo.com/stack-introduction/) |
| Assembly basics | [hackndo — Assembly Basics](https://beta.hackndo.com/assembly-basics/) |
| Buffer offset generator | [Wiremask — BOF Pattern Generator](https://wiremask.eu/tools/buffer-overflow-pattern-generator/) |

## GDB Cheat Sheet

Quality-of-life GDB configuration used throughout this project — Intel syntax, unlimited output, and an automatic status dump (disassembly, frame info, registers, and stack) on every stop.

**Session config:**

```gdb
set disassembly-flavor intel
set height 0
define hook-stop
disass
echo ------------------------- [FRAME] -------------------------\n
info frame
echo ------------------------- [REGISTERS] -------------------------\n
info reg
echo ------------------------- [ESP] -------------------------\n
x/10wx $esp
end
```

**`~/.gdbinit` (persistent):**

```gdb
set disassembly-flavor intel
set height 0
info fun
```

## Write-ups

Detailed, level-by-level write-ups (vulnerability analysis, exploit code, and rebuilt binaries where applicable) live under [`/writeups`](./writeups):

```
writeups/
├── level00/
├── level01/
├── level02/
├── level03/
├── level04/
├── level05/
├── level06/
├── level07/
├── level08/
└── level09/
```

Each folder contains a `README.md` explaining the vulnerability, the exploit/patch, and the steps to reproduce it.

## Disclaimer

This project was completed for **educational purposes** as part of a 42 School–style security curriculum. All techniques documented here target intentionally vulnerable binaries provided within the Override ISO and are **not** intended for use against systems you do not own or have explicit authorization to test.


## Team

This project was written as a team with the awesome **[@onaciri](https://github.com/onaciri)**.

