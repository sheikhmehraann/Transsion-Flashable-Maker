# Transsion Flashable Maker

Pure-Rust pipeline for Transsion ROMs (Full OTA, Incremental OTA, and Transsion FRBox firmware). Extracts `system.img`, unpacks it, patches `ro.vendor.tran.anti.crack.p7.support=1` to `ro.vendor.tran.anti.crack.p7.support=0` in `init.rc`, repacks `system.img`, and either uploads `system.img` directly to GoFile or builds a dual-slot recovery flashable ZIP.

## Supported Inputs

- **Full OTA**: ZIP containing `payload.bin` (streams `payload.bin` directly over HTTP Range).
- **Incremental OTA**: Incremental `payload.bin` ZIP paired with `--base-url` (Base Full OTA).
- **Transsion Firmware / FRBox**: Archive containing `super.img` at the root (plus optional regional overrides), unpacked via `liblp` directly over sparse `super.img`.

## Anti-Crack Patch

For EROFS and EXT4 `system.img` images (sparse or raw):
1. Unpacks `system.img`.
2. Locates `system/etc/init/hw/init.rc` (or `system/system/etc/init/hw/init.rc`).
3. Replaces `ro.vendor.tran.anti.crack.p7.support=1` with `ro.vendor.tran.anti.crack.p7.support=0`.
4. Repacks `system.img`.

## Output Modes

- `system-gofile`: uploads the patched `<codename>-<version>-system.img` directly to GoFile.
- `flashable`: builds `<codename>-<version>-Flashable.zip` (dual-slot A/B, ZSTD compressed except `boot`, `vendor_boot`, `lk`, `vbmeta`) and uploads to GoFile.

## CLI Usage

```bash
./bin/transsion-maker pipeline \
  --rom-type auto \
  --url "https://..." \
  --output-mode system-gofile \
  --work-dir /tmp/tfm_work \
  --output-dir /tmp/tfm_out \
  --device "Infinix GT 20 Pro" \
  --codename "X6871" \
  --version "16.3.0.165SP09(IN007PF001AZ)"
```

Individual commands:

```bash
./bin/transsion-maker download <url> <output_file>
./bin/transsion-maker extract <archive> <out_dir>
./bin/transsion-maker unpack-super <super.img> <out_dir>
./bin/transsion-maker merge <extracted_dir> <stage_dir> --region IN
./bin/transsion-maker patch-system <system.img> [--output <patched.img>]
./bin/transsion-maker build --stage-dir <stage_dir> --output ./out --device "Infinix GT 20 Pro" --codename X6871 --version "16.3.0.165SP09(IN007PF001AZ)"
./bin/transsion-maker upload <file>
```
