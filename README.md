# Transsion Flashable Maker

Pure-Rust pipeline that converts Transsion stock firmware packages (base + regional sparse `super.img` and static partitions) into dual-slot recovery-flashable ZIP archives.

## Features

- Zero-copy parallel Android `liblp` `super.img` unpacker directly over sparse images without temporary unsparse copies.
- Full-scan base and regional merge that preserves real regional overrides (`tr_*`, `vbmeta`, `tkv`) while skipping regional all-zero stubs.
- Dual-slot A/B flashing always enabled for all slotted partitions.
- Root-level image packaging with no `firmware/` or `images/` subdirectory.
- Full multi-threaded ZSTD compression (`--zst-level 1..22`) and ZIP Deflate compression (`--zip-level 0..9`).
- Output naming: `<codename>-<version>-Flashable.zip` (for example `X6871-16.3.0.155SP22-IN009PF001AZ-Flashable.zip`).
- Concurrent 32-connection HTTP Range downloader (FRBox, GoFile, Pixeldrain, Google Drive, MediaFire, Dropbox, SourceForge, OneDrive) and streaming `rustls` GoFile uploader with single-pass SHA-256.
- Static ARM64 recovery `update-binary` supporting `phhusson/lptools` syntax, `liblp` `super` partition cleanup, and optional post-flash verification.

## Layout

- `crates/cli` - host CLI (`bin/transsion-maker`).
- `crates/flasher` - static ARM64 recovery `update-binary` (`assets/META-INF/com/google/android/update-binary`).
- `assets/META-INF/bin/` - static ARM64 `avbctl` and `lptools`.
- `.github/workflows/ci.yml` - tests, static musl builds, QEMU ARM64 E2E verification, and binary publishing.
- `.github/workflows/release-rom.yml` - full stock ROM download, unpack, merge, build, and GoFile upload pipeline.
- `.github/workflows/inspect-rom.yml` - deep stock ROM static + `super.img` audit report generator.

## CLI Usage

```bash
./bin/transsion-maker pipeline \
  --url "https://frbox.transsion.com/disk/s/..." \
  --work-dir /tmp/tfm_work \
  --output-dir ./out \
  --device "Infinix GT 20 Pro" \
  --codename "X6871" \
  --version "16.3.0.155SP22(IN009PF001AZ)" \
  --region "IN" \
  --zst-level 3 \
  --zip-level 0
```

Individual commands:

```bash
./bin/transsion-maker download <url> <output_file>
./bin/transsion-maker extract <archive> <out_dir>
./bin/transsion-maker unpack-super <super.img> <out_dir>
./bin/transsion-maker merge <extracted_dir> <stage_dir> --region IN
./bin/transsion-maker inspect <extracted_dir> --report report.md
./bin/transsion-maker build --stage-dir <stage_dir> --output ./out --device "Infinix GT 20 Pro" --codename X6871 --version "16.3.0.155SP22(IN009PF001AZ)"
./bin/transsion-maker upload <file>
```
