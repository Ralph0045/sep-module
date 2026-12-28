# sep-module

A standalone PongoOS kernel module that adds Secure Enclave Processor (SEP) exploitation support for **Apple A8** and **A8X** devices.

## What it does

- **SHC capture & replay** – Captures and replays the SEP state needed to get code execution in SEPROM before iOS boots.
- **SEP firmware loading** – Parses, patches, and loads unsigned SEP firmware (`sepfw`) into TrustZone memory.
- **SEPROM mailbox emulation** – Emulates the SEPROM mailbox handshake so iOS can boot and talk to the reloaded SEPOS on tethered boots and restores.

## Building

You'll need Xcode (with the iOS SDK), `clang` with `armv7a-none-eabi` support (for `src/shellcode/`), `python3`, `make`, and `git`.

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer ./build.sh
```

If `PongoOS` isn't already present, `build.sh` will clone [palera1n/PongoOS](https://github.com/palera1n/PongoOS) automatically.

## Usage

> [!WARNING]
> **A8X (`0x7001`) note:** `sep emu` hasn't been tested on A8X and is intentionally disabled on `0x7001`.

To boot an unsigned SEPOS:

1. Boot `PongoOS` on the device. Use the palera1n fork. Make sure tz0 and tz1 are unlocked (tz status).
2. Upload `build/sep-module` over USB and load it with `modload`.
3. Upload a **signed SEP `.img4`** (from a signed firmware) and run `sep sepfw`.
4. Upload the device's `shc` block and run `sep replay`.
   - Uses `650000` ticks by default; you can check timing with `sep observe` and pass a custom value via `sep replay <ticks>`.
   - Wait for `sep pwned: successfully obtained SEPROM code execution`.
5. Upload the target **unsigned SEP `.im4p`** (from the target IPSW) and run `sep reload`.
6. Run `sep emu` (A8 `0x7000` only) to start the mailbox emulator, then boot iOS with `bootx`.

## Credits

Based on [feiyehua/atera1n](https://github.com/feiyehua/atera1n).

## Disclaimer

- Only tested on one A8 (iPhone 6) device and one A8X device (iPad Air 2) — other models, board configs, or iOS versions may behave differently.
- `sep emu` is untested on A8X (`0x7001`) and blocked in code.
- Parts of this module were written with AI assistance. Read through the code and use it at your own risk.
- No warranty provided. You are messing with low level stuff

## License

GPL-2.0-only — see [LICENSE](LICENSE).
