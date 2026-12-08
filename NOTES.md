# 3DLuxe kids watch — Doom notes

## Hardware (from board pics)
- **SoC:** HX-Tech **HX3302B** (LQFP-64, marked `AH414vGE`)
  - 32-bit **OpenRISC 1000, little-endian, no delay slots**
  - 64 KiB SRAM @ `0x00000000`, 2 MiB RAM @ `0x02000000`, SPI flash XIP-mapped @ `0x06000000`
- **Flash:** Zbit **ZB25VQ64C** (`25VQ64CTJG`), 8 MiB, 2.3–3.6 V (3.3 V OK). Pin 1 = corner by the dot.
- **microSD slot** (WAD can live on SD like the camera port; watch may also have an SD-card firmware update path)
- 32.768 kHz RTC crystal, a `TX` test pad (likely UART).
- Speaker + battery currently detached; powers from USB.

## Prior art (same SoC)
- andrewspode/hx3302b-x9s-camera — full RE of an HX3302B kids camera, OR1K-LE GCC toolchain, SDK, **Doom (doomgeneric) running ~30 fps**
  - https://github.com/andrewspode/hx3302b-x9s-camera
  - https://spodesabode.com/articles/reverse-engineering-a-childrens-camera/
- Sprite_tm, kid-cam firmware modding (found the ISA): https://spritesmods.com/?art=kid_cam
- Ghidra OR1K-LE: https://github.com/Spritetm/ghidra-or1k-le-hack (import flash @ `0x06000000`)
- Camera firmware image: 512-byte header, `BLDR` magic @ offset 4, checksum not verified by firmware.

## Status
- [ ] Clean flash dump (first attempt was garbage: only `0xFF`/`0x7F` bytes -> bad DO contact / bus contention)
- [ ] Confirm `BLDR` header, load into Ghidra
- [ ] Find SD update filename in dump (camera used `Xly100s.bin` / `hx330x_sdk.bin` — product-specific, do NOT guess)
- [ ] Find watch equivalents of display/present, palette, ADC/keys, now_ms, file I/O
- [ ] Port andrewspode's `doom/` platform layer, flash with clip

## Dump tips
- Clean legs with IPA (pins 1, 2, 7 especially), slowest speed, set chip manually (ZB25VQ64 / W25Q64), ignore Detect.
- Read 2–3 times, only trust matching reads. andrewspode also found in-circuit clipping fiddly, needed repeats.
- Dumps may contain personal photos/settings — check before publishing.
