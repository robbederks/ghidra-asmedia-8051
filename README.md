# Ghidra Processor Module for ASMedia's 8051 Variant

ASMedia's 8051-based chips sometimes have expanded CODE / XDATA space, and the firmware that runs on these chips often has code constructs that are difficult for Ghidra to understand.
This processor module is an attempt at making it easier to disassemble and decompile that firmware.

> [!CAUTION]
> This module is a work-in-progress and has not gone through any rigorous testing.
> In particular, the behavior of the CODE bank switching needs to be verified against real hardware.

Target features of this processor module include:

- Custom SLEIGH specification:
  - [x] Support expanded CODE and XDATA address spaces through handling of the `DPX` and `PSBANK` SFRs.
  - [x] Map bit-addressable SFR bits through separate 8-bit blocks so addresses like `BITS:af` map to `SFR:a8.7`.
  - [ ] Custom P-Code opcodes to enable the analyzer to handle complex firmware-based operations
    - [ ] 32-bit literal load (USB-to-NVMe bridge only, also needs to fix control flow to jump over the literal value)
    - [ ] Switch-case sequences?
    - [ ] Banked call?
    - [ ] Multi-byte arithmetic and loads/stores?
- Firmware image loader:
  - [ ] Support for raw code binaries and full images with headers:
    - [x] xHC firmware images (ASM1042, ASM1042A, ASM1142, ASM2142/ASM3142, ASM3242, etc.)
    - [x] Promontory firmware images (Promontory, Promontory-LP, Promontory-19, Promontory-21, etc.)
    - [x] ASM246x USB-to-NVMe bridge firmware images with ASMedia length/checksum/CRC wrapper
    - [ ] Autodetecting firmware type:
      - [x] Raw binary
      - [x] xHC flash image
      - [x] Promontory image
      - [x] ASM246x USB-to-NVMe bridge image
  - [x] Properly map memory spaces based on chip type:
    - [x] Support for CODE bank switching (common bank + paged banks)
    - [x] Support for expanded XDATA space
    - [x] XRAM/MMIO sizes and offsets for different ASMedia chip families
  - [ ] Load data and BSS sections into XRAM from firmware binaries, handling both:
    - [ ] C runtime init-like format
    - [ ] Keil format
- Analysis features:
  - [ ] Cross-reference tracking for CODE/XDATA pointers
    - [x] Generic 8051 direct call/jump/branch target recovery across mapped CODE blocks
    - [x] Generic 8051 call fallthrough recovery for direct calls to return-capable callees
    - [x] ASM246x direct banked stubs (`mov dptr,#target; ajmp 0300/0311`)
    - [x] ASM246x constant `mov dptr,#addr; movx` XDATA references
    - [x] ASM246x R3-selected helper callsite references when `R3/R2/R1` constants are locally recoverable
  - [ ] Identification of function signatures (switch-case, banked function calls)
  - [ ] Recognition of 32-bit constant loads and multi-byte arithmetic
  - [ ] P-Code emulation helper for complex code constructs

## ASM246x USB-to-NVMe Bridge Images

The ASM246x bridge loader handles images with the wrapper used by
`fw_tinygrad.bin`:

```text
uint32_le body_length
body
0xa5
sum(body) & 0xff
crc32_le(body)
```

For the currently understood ASM2464PD stock image, the body length is
`0x17ed6`, which maps as:

| Block | Body offset | Load address | Size | Overlay |
| --- | ---: | ---: | ---: | --- |
| `CODE_COMMON` | `0x00000` | `CODE:0x0000` | `0x8000` | no |
| `CODE_BANK0` | `0x08000` | `CODE:0x8000` | `0x7f6b` | no |
| `CODE_BANK1` | `0x0ff6b` | `CODE:0x8000` | `0x7f6b` | yes |

There is no bank-2 payload in this image. The analyzer labels the common
bank-switch trampolines at `0x0300` and `0x0311`, then resolves conservative
direct stubs of the form `mov dptr,#target; ajmp 0300/0311`.
In the default analyzer mode, the two shared trampolines are bounded functions,
resolved stubs are bounded thunk functions, and selected banked targets are
ordinary functions. Stub names are shaped like `bank0_c7a5_stub_0507`, and
selected banked targets are named like `bank0_c7a5`. This preserves navigation
and decompiler call semantics while keeping each dispatch veneer constrained to
its exact 5-byte body. The physical `AJMP` from each veneer to `0x0300`/`0x0311`
is recorded as a non-flow reference so Ghidra does not merge the whole veneer
table into one multi-entry subroutine during generic function repair.

The analyzer also labels the common R3-selected helper family at `0x0ac1`,
`0x0adc`, `0x0bc8`, and `0x0be6`, annotates their register calling convention,
and adds XDATA references for constant `R3/R2/R1` helper callsites when `R3 <
0x80` and the selected target page is mapped. For those calls, `R3` selects
`DPX=(R3-1)&0x7f` and `R2:R1` supplies the 16-bit address. Selectors `R3 >=
0x80` are left as generic non-XDATA helper calls until the target source is
understood. It intentionally does not infer through unknown calls, branches, or
dynamic `DPX` state. Semantic names such as USB4 sideband registers should be
added later only for addresses whose meaning is known.

The analyzer also performs conservative 8051 direct-flow recovery from decoded
instructions. It resolves direct `LCALL`/`ACALL`/jump/branch targets in the
current CODE block or the matching common/overlay block and may seed disassembly
there, but it does not invent generic names for those targets. In default mode
it does not create functions for those recovered targets and does not set flow
overrides. Callees that begin by popping `DPL`/`DPH` are treated as
return-address-consuming dispatch helpers, so inline tables after those calls
are intentionally left as data instead of being decoded as fallthrough code.

The default ASMedia analyzer is intended to be safe inside Ghidra's normal
auto-analysis queue: it creates labels, references, comments, and limited
disassembly seeds for generic direct-flow recovery. It only materializes
evidence-backed ASMedia bank-dispatch functions/thunks by default. For
exploratory work where broad generic recovered targets should also become
`Function` objects, use `AnalyzeAsm246xFunctions.java` with Ghidra's generic
repair and no-return analyzers disabled.

For direct `mov dptr,#addr` sequences in ASM246x bridge images, the loader scans
a short straight-line window until `movx @dptr` / `movx a,@dptr`, stopping at
control flow, `DPTR`/`DPX` clobbers, or a new `mov dptr`. It stamps an
instruction context that marks those direct accesses as known XDATA bank 0, and
the analyzer adds matching references and labels, including simple `inc dptr`
runs. This makes those accesses decompile as named `xdata_00000`-style symbols
instead of `in_DPX << 16 | addr`. This is deliberately narrower than
forcing `DPX=0`: helper bodies, indirect pointer paths, and callsites where the
bank is selected through `R3` still preserve the dynamic `DPX` expression unless
the analyzer can add a separate evidence-backed reference.

Headless import and validation, using an external module checkout:

```sh
GHIDRA_INSTALL_DIR=/path/to/ghidra \
  /path/to/ghidra/support/gradle/gradlew -p /path/to/ghidra-asmedia-8051 buildExtension

GHIDRA_HEADLESS_JAVA_OPTIONS=-Dghidra.external.modules=/path/to/ghidra-asmedia-8051 \
  /path/to/ghidra/support/analyzeHeadless /tmp/ghidra-bridge-verify bridge_test \
  -import /path/to/fw_tinygrad.bin \
  -processor ASMedia-8051:LE:24:default -cspec default \
  -noanalysis \
  -scriptPath /path/to/ghidra-asmedia-8051/ghidra_scripts \
  -postScript AnalyzeAsm246xSafe.java \
  -postScript VerifyAsm246xImport.java \
  -deleteProject
```

The explicit function-materialization pass is separate:

```sh
GHIDRA_HEADLESS_JAVA_OPTIONS=-Dghidra.external.modules=/path/to/ghidra-asmedia-8051 \
  /path/to/ghidra/support/analyzeHeadless /tmp/ghidra-bridge-functions bridge_functions \
  -import /path/to/fw_tinygrad.bin \
  -processor ASMedia-8051:LE:24:default -cspec default \
  -noanalysis \
  -scriptPath /path/to/ghidra-asmedia-8051/ghidra_scripts \
  -postScript AnalyzeAsm246xFunctions.java \
  -postScript VerifyAsm246xImport.java \
  -deleteProject
```
