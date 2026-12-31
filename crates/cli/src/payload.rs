use crate::bsdiff;
use crate::http::{self, DownloadTarget};
use crate::remote_zip::RemoteZip;
use anyhow::{Context, Result, anyhow, bail};
use byteorder::{BigEndian, ReadBytesExt};
use bzip2::read::BzDecoder;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::{NamedTempFile, TempDir};
use xz2::read::XzDecoder;
use zip::{CompressionMethod, ZipArchive};

const CRAU_MAGIC: &[u8; 4] = b"CrAU";
const IO_BUF: usize = 2 * 1024 * 1024;
const WAVE_BYTE_BUDGET: u64 = 2500 * 1024 * 1024;

pub const OP_REPLACE: u64 = 0;
pub const OP_REPLACE_BZ: u64 = 1;
pub const OP_MOVE: u64 = 2;
pub const OP_BSDIFF: u64 = 3;
pub const OP_SOURCE_COPY: u64 = 4;
pub const OP_SOURCE_BSDIFF: u64 = 5;
pub const OP_ZERO: u64 = 6;
pub const OP_DISCARD: u64 = 7;
pub const OP_REPLACE_XZ: u64 = 8;
pub const OP_BROTLI_BSDIFF: u64 = 10;
pub const OP_REPLACE_ZSTD: u64 = 14;

const SPARSE_HOLE_BLOCK: u64 = u64::MAX;

#[derive(Debug, Clone, Default)]
pub struct Extent {
    pub start_block: u64,
    pub num_blocks: u64,
}

#[derive(Debug, Clone, Default)]
pub struct InstallOp {
    pub op_type: u64,
    pub data_offset: u64,
    pub data_length: u64,
    pub src_extents: Vec<Extent>,
    pub src_length: u64,
    pub dst_extents: Vec<Extent>,
    pub data_sha256: Vec<u8>,
}

impl InstallOp {
    pub fn uses_source_image(&self) -> bool {
        matches!(
            self.op_type,
            OP_MOVE | OP_BSDIFF | OP_SOURCE_COPY | OP_SOURCE_BSDIFF | OP_BROTLI_BSDIFF
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct PartitionUpdate {
    pub name: String,
    pub old_size: u64,
    pub old_sha256: Vec<u8>,
    pub new_size: u64,
    pub new_sha256: Vec<u8>,
    pub operations: Vec<InstallOp>,
    pub hash_tree_data_extent: Option<Extent>,
    pub hash_tree_extent: Option<Extent>,
    pub hash_tree_algorithm: String,
    pub hash_tree_salt: Vec<u8>,
}

impl PartitionUpdate {
    pub fn needs_base_image(&self) -> bool {
        self.operations.iter().any(InstallOp::uses_source_image)
    }

    pub fn effective_output_size(&self, block_size: u64) -> u64 {
        if self.new_size > 0 {
            return self.new_size;
        }
        self.operations
            .iter()
            .flat_map(|op| &op.dst_extents)
            .map(|e| (e.start_block + e.num_blocks) * block_size)
            .max()
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub block_size: u64,
    pub minor_version: u64,
    pub partitions: Vec<PartitionUpdate>,
}

pub enum OtaBacking {
    RemoteStored {
        target: DownloadTarget,
        data_base: u64,
    },
    Local {
        _temp_dir: Option<TempDir>,
        path: PathBuf,
        data_base: u64,
    },
}

pub struct OpenedOta {
    pub backing: OtaBacking,
    pub manifest: Manifest,
    pub metadata: Option<String>,
}

impl OpenedOta {
    pub fn open(input: &str, work_dir: &Path, connections: usize) -> Result<Self> {
        let trimmed = input.trim();
        let is_remote = trimmed.starts_with("http://") || trimmed.starts_with("https://");

        if is_remote {
            if let Some(remote) = Self::try_open_remote(trimmed)? {
                return Ok(remote);
            }
            let effective = crate::hosts::resolve_url(trimmed)?;
            let dl_dir = work_dir.join("dl");
            fs::create_dir_all(&dl_dir)?;
            let report = http::download_to_dir(&effective, &dl_dir, None, connections, false)?;
            return Self::open_local(&report.path, true);
        }

        let path = Path::new(trimmed);
        if !path.exists() {
            bail!("OTA input file not found: {}", path.display());
        }
        Self::open_local(path, false)
    }

    pub fn try_open_remote(input: &str) -> Result<Option<Self>> {
        let trimmed = input.trim();
        if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
            return Ok(None);
        }
        let target = crate::hosts::resolve_url(trimmed)?;
        let probe = http::probe_url(&target);
        let mut effective = target;
        if !probe.final_url.is_empty() && probe.final_url != effective.url {
            effective.url = probe.final_url.clone();
        }
        if !probe.accept_ranges {
            return Ok(None);
        }
        let Some(total_size) = probe.total_size else {
            return Ok(None);
        };
        if total_size < 64 {
            return Ok(None);
        }

        let head = http::fetch_range_vec(&effective, 0, 4)?;
        if &head[0..4] == CRAU_MAGIC {
            let hdr = http::fetch_range_vec(&effective, 0, 24)?;
            let (version, man_len, sig_len) = parse_crau_header(&hdr)?;
            if version != 2 {
                bail!("unsupported payload.bin version {}", version);
            }
            let man_bytes = http::fetch_range_vec(&effective, 24, man_len as usize)?;
            let manifest = parse_manifest(&man_bytes)?;
            return Ok(Some(Self {
                backing: OtaBacking::RemoteStored {
                    target: effective,
                    data_base: 24 + man_len + sig_len,
                },
                manifest,
                metadata: None,
            }));
        }

        if &head[0..4] == b"PK\x03\x04" {
            let rz = RemoteZip::open(effective.clone(), total_size)?;
            let metadata = rz
                .read_entry_small("META-INF/com/android/metadata", 256 * 1024)
                .ok()
                .flatten()
                .map(|b| String::from_utf8_lossy(&b).into_owned());

            if let Some(p_entry) = rz.find("payload.bin")
                && p_entry.method == 0
            {
                let p_start = rz.data_start(p_entry)?;
                let hdr = rz.read_slice(p_start, 24)?;
                let (version, man_len, sig_len) = parse_crau_header(&hdr)?;
                if version != 2 {
                    bail!("unsupported payload.bin version {}", version);
                }
                let man_bytes = rz.read_slice(p_start + 24, man_len as usize)?;
                let manifest = parse_manifest(&man_bytes)?;
                return Ok(Some(Self {
                    backing: OtaBacking::RemoteStored {
                        target: effective,
                        data_base: p_start + 24 + man_len + sig_len,
                    },
                    manifest,
                    metadata,
                }));
            }
        }

        Ok(None)
    }

    pub fn open_local(path: &Path, delete_after_extract: bool) -> Result<Self> {
        let mut f = File::open(path)?;
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic)?;

        if &magic == CRAU_MAGIC {
            let mut hdr = [0u8; 24];
            f.seek(SeekFrom::Start(0))?;
            f.read_exact(&mut hdr)?;
            let (version, man_len, sig_len) = parse_crau_header(&hdr)?;
            if version != 2 {
                bail!("unsupported payload.bin version {}", version);
            }
            let mut man_bytes = vec![0u8; man_len as usize];
            f.read_exact(&mut man_bytes)?;
            let manifest = parse_manifest(&man_bytes)?;
            return Ok(Self {
                backing: OtaBacking::Local {
                    _temp_dir: None,
                    path: path.to_path_buf(),
                    data_base: 24 + man_len + sig_len,
                },
                manifest,
                metadata: None,
            });
        }

        if &magic == b"PK\x03\x04" {
            let mut archive = ZipArchive::new(f)?;
            let metadata = archive
                .by_name("META-INF/com/android/metadata")
                .ok()
                .and_then(|mut entry| {
                    let mut s = String::new();
                    entry.read_to_string(&mut s).ok().map(|_| s)
                });

            let mut stored_off: Option<u64> = None;
            let mut found_idx: Option<usize> = None;
            for i in 0..archive.len() {
                let entry = archive.by_index(i)?;
                if entry
                    .name()
                    .rsplit('/')
                    .next()
                    .is_some_and(|n| n.eq_ignore_ascii_case("payload.bin"))
                {
                    if entry.compression() == CompressionMethod::Stored {
                        stored_off = Some(entry.data_start());
                    }
                    found_idx = Some(i);
                    break;
                }
            }

            if let Some(offset) = stored_off {
                drop(archive);
                let mut f = File::open(path)?;
                f.seek(SeekFrom::Start(offset))?;
                let mut hdr = [0u8; 24];
                f.read_exact(&mut hdr)?;
                let (version, man_len, sig_len) = parse_crau_header(&hdr)?;
                if version != 2 {
                    bail!("unsupported payload.bin version {}", version);
                }
                let mut man_bytes = vec![0u8; man_len as usize];
                f.read_exact(&mut man_bytes)?;
                let manifest = parse_manifest(&man_bytes)?;
                return Ok(Self {
                    backing: OtaBacking::Local {
                        _temp_dir: None,
                        path: path.to_path_buf(),
                        data_base: offset + 24 + man_len + sig_len,
                    },
                    manifest,
                    metadata,
                });
            }

            if let Some(idx) = found_idx {
                let tmp = tempfile::tempdir()?;
                let payload_path = tmp.path().join("payload.bin");
                {
                    let mut entry = archive.by_index(idx)?;
                    let mut out = File::create(&payload_path)?;
                    io::copy(&mut entry, &mut out)?;
                }
                drop(archive);
                if delete_after_extract {
                    let _ = fs::remove_file(path);
                }
                let mut opened = Self::open_local(&payload_path, false)?;
                opened.metadata = metadata;
                if let OtaBacking::Local { _temp_dir, .. } = &mut opened.backing {
                    *_temp_dir = Some(tmp);
                }
                return Ok(opened);
            }
        }

        if delete_after_extract {
            let _ = fs::remove_file(path);
        }
        bail!(
            "unsupported OTA archive format: {} (expected payload.bin or OTA .zip)",
            path.display()
        )
    }

    pub fn metadata_field(&self, key: &str) -> Option<&str> {
        let text = self.metadata.as_deref()?;
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{}=", key)).map(str::trim))
    }

    pub fn extract_partitions(
        &self,
        selected_names: &[String],
        out_dir: &Path,
        old_dir: Option<&Path>,
        verified_old_hashes: Option<&HashMap<String, Vec<u8>>>,
        connections: usize,
        verify_hashes: bool,
    ) -> Result<Vec<(String, PathBuf)>> {
        fs::create_dir_all(out_dir)?;

        let want: HashSet<&str> = selected_names.iter().map(String::as_str).collect();
        let selected_parts: Vec<&PartitionUpdate> = self
            .manifest
            .partitions
            .iter()
            .filter(|p| want.contains(p.name.as_str()))
            .collect();

        if selected_parts.is_empty() {
            bail!("no matching partitions to extract");
        }

        let _sparse_guard: Option<NamedTempFile>;
        let (src_file, data_base): (Arc<File>, u64) = match &self.backing {
            OtaBacking::Local {
                path, data_base, ..
            } => {
                _sparse_guard = None;
                (Arc::new(File::open(path)?), *data_base)
            }
            OtaBacking::RemoteStored { target, data_base } => {
                let spans: Vec<(u64, u64)> = selected_parts
                    .iter()
                    .flat_map(|p| &p.operations)
                    .filter(|op| op.data_length > 0)
                    .map(|op| (*data_base + op.data_offset, op.data_length))
                    .collect();

                let tmp_file = NamedTempFile::new_in(out_dir)?;
                let max_rel_end = selected_parts
                    .iter()
                    .flat_map(|p| &p.operations)
                    .filter(|op| op.data_length > 0)
                    .map(|op| op.data_offset + op.data_length)
                    .max()
                    .unwrap_or(0);
                tmp_file.as_file().set_len(max_rel_end)?;

                if !spans.is_empty() {
                    http::fetch_ranges_into_file(
                        target,
                        &spans,
                        tmp_file.as_file(),
                        *data_base,
                        connections,
                    )?;
                }

                let f = Arc::new(tmp_file.reopen()?);
                _sparse_guard = Some(tmp_file);
                (f, 0)
            }
        };

        let mut old_files: HashMap<&str, Arc<File>> = HashMap::new();
        for part in &selected_parts {
            if part.needs_base_image() {
                let dir = old_dir.ok_or_else(|| {
                    let pre = self.metadata_field("pre-build").unwrap_or("unknown");
                    anyhow!(
                        "partition '{}' uses delta operations; base images are required (expected pre-build: {})",
                        part.name,
                        pre
                    )
                })?;
                let old_path = dir.join(format!("{}.img", part.name));
                if !old_path.exists() {
                    bail!(
                        "missing base partition image {} for delta partition {}",
                        old_path.display(),
                        part.name
                    );
                }
                if verify_hashes && !part.old_sha256.is_empty() {
                    let old_meta_len = old_path.metadata()?.len();
                    let check_len = if part.old_size > 0 && old_meta_len >= part.old_size {
                        part.old_size
                    } else {
                        old_meta_len
                    };
                    if let Some(preverified) = verified_old_hashes.and_then(|m| m.get(&part.name))
                        && old_meta_len == check_len
                    {
                        if preverified != &part.old_sha256 {
                            bail!(
                                "base image {} SHA-256 mismatch (expected {}, got {})",
                                part.name,
                                hex_encode(&part.old_sha256),
                                hex_encode(preverified)
                            );
                        }
                    } else {
                        let actual_hex = http::compute_sha256_prefix(&old_path, check_len)?;
                        let expected_hex = hex_encode(&part.old_sha256);
                        if actual_hex != expected_hex {
                            bail!(
                                "base image {} SHA-256 mismatch (expected {}, got {})",
                                part.name,
                                expected_hex,
                                actual_hex
                            );
                        }
                    }
                }
                old_files.insert(part.name.as_str(), Arc::new(File::open(&old_path)?));
            }
        }

        struct OpTask<'a> {
            name: &'a str,
            dst: Arc<File>,
            old: Option<Arc<File>>,
            out_size: u64,
            op: &'a InstallOp,
        }
        struct OutputPart<'a> {
            part: &'a PartitionUpdate,
            path: PathBuf,
            dst: Arc<File>,
            expected_size: u64,
        }

        let mut tasks: Vec<OpTask<'_>> = Vec::new();
        let mut outputs: Vec<OutputPart<'_>> = Vec::new();

        for part in &selected_parts {
            let out_size = part.effective_output_size(self.manifest.block_size);
            let out_path = out_dir.join(format!("{}.img", part.name));
            let dst = Arc::new(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&out_path)?,
            );
            dst.set_len(out_size)?;

            let old = old_files.get(part.name.as_str()).cloned();
            for op in &part.operations {
                tasks.push(OpTask {
                    name: part.name.as_str(),
                    dst: Arc::clone(&dst),
                    old: old.clone(),
                    out_size,
                    op,
                });
            }
            outputs.push(OutputPart {
                part,
                path: out_path,
                dst,
                expected_size: out_size,
            });
        }

        tasks.par_iter().try_for_each(|t| {
            apply_op(
                &src_file,
                &t.dst,
                t.old.as_deref(),
                t.name,
                data_base,
                self.manifest.block_size,
                t.out_size,
                t.op,
                verify_hashes,
            )
        })?;

        let mut result_paths = Vec::with_capacity(outputs.len());
        for out in outputs {
            write_hash_tree(&out.dst, out.part, self.manifest.block_size)?;
            out.dst.set_len(out.expected_size)?;
            out.dst.sync_all()?;
            drop(out.dst);

            if verify_hashes && !out.part.new_sha256.is_empty() {
                let actual = http::compute_sha256(&out.path)?;
                let exp = hex_encode(&out.part.new_sha256);
                if actual != exp {
                    bail!(
                        "extracted {}.img SHA-256 verification failed (expected {}, got {})",
                        out.part.name,
                        exp,
                        actual
                    );
                }
            }
            result_paths.push((out.part.name.clone(), out.path));
        }

        Ok(result_paths)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn extract_ota_waves<F>(
    target: &OpenedOta,
    selected_names: &[String],
    out_dir: &Path,
    base_url: Option<&str>,
    old_dir: Option<&Path>,
    work_dir: &Path,
    connections: usize,
    mut on_wave: F,
) -> Result<usize>
where
    F: FnMut(Vec<(String, PathBuf)>) -> Result<()>,
{
    fs::create_dir_all(out_dir)?;

    let want: HashSet<&str> = selected_names.iter().map(String::as_str).collect();
    let active_parts: Vec<&PartitionUpdate> = target
        .manifest
        .partitions
        .iter()
        .filter(|p| want.contains(p.name.as_str()) && !p.operations.is_empty())
        .collect();

    if active_parts.is_empty() {
        bail!("no matching partitions to extract");
    }

    let full_parts: Vec<String> = active_parts
        .iter()
        .filter(|p| !p.needs_base_image())
        .map(|p| p.name.clone())
        .collect();
    let delta_parts: Vec<&PartitionUpdate> = active_parts
        .iter()
        .copied()
        .filter(|p| p.needs_base_image())
        .collect();

    if delta_parts.is_empty() && base_url.is_some() {
        println!("[ota-gofile] Target is a full OTA; skipping base OTA download");
    }

    let mut total_done = 0usize;
    if !full_parts.is_empty() {
        let extracted = target.extract_partitions(&full_parts, out_dir, None, None, connections, true)?;
        total_done += extracted.len();
        on_wave(extracted)?;
    }

    let mut from_old_dir: Vec<String> = Vec::new();
    let mut need_from_base: Vec<&PartitionUpdate> = Vec::new();
    for p in delta_parts {
        if old_dir.is_some_and(|d| d.join(format!("{}.img", p.name)).exists()) {
            from_old_dir.push(p.name.clone());
        } else {
            need_from_base.push(p);
        }
    }

    if !from_old_dir.is_empty() {
        let extracted = target.extract_partitions(
            &from_old_dir,
            out_dir,
            old_dir,
            None,
            connections,
            true,
        )?;
        total_done += extracted.len();
        on_wave(extracted)?;
    }

    if !need_from_base.is_empty() {
        let Some(b_url) = base_url else {
            let pre = target
                .metadata_field("pre-build")
                .unwrap_or("previous base OTA build");
            bail!(
                "target OTA is incremental (delta operations in: {}); pass --base-url or --old-dir matching '{}'",
                need_from_base
                    .iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                pre
            );
        };

        let base = if !b_url.starts_with("http://") && !b_url.starts_with("https://") {
            OpenedOta::open_local(Path::new(b_url), false)?
        } else if let Some(remote) = OpenedOta::try_open_remote(b_url)? {
            remote
        } else {
            let dl_dir = work_dir.join("base_dl");
            fs::create_dir_all(&dl_dir)?;
            let t = crate::hosts::resolve_url(b_url)?;
            let rep = http::download_to_dir(&t, &dl_dir, Some("base.zip"), connections, false)?;
            OpenedOta::open_local(&rep.path, true)?
        };

        if let (Some(bp), Some(tp)) = (
            base.metadata_field("post-build"),
            target.metadata_field("pre-build"),
        ) && bp != tp
        {
            println!(
                "[ota-gofile] Warning: base post-build '{}' differs from target pre-build '{}'",
                bp, tp
            );
        }

        let mut waves: Vec<Vec<String>> = Vec::new();
        let mut cur_wave: Vec<String> = Vec::new();
        let mut cur_bytes = 0u64;
        for p in &need_from_base {
            let sz = p.effective_output_size(target.manifest.block_size);
            if !cur_wave.is_empty() && cur_bytes + sz > WAVE_BYTE_BUDGET {
                waves.push(std::mem::take(&mut cur_wave));
                cur_bytes = 0;
            }
            cur_wave.push(p.name.clone());
            cur_bytes += sz;
        }
        if !cur_wave.is_empty() {
            waves.push(cur_wave);
        }

        let base_sha_map: HashMap<String, Vec<u8>> = base
            .manifest
            .partitions
            .iter()
            .filter(|p| !p.new_sha256.is_empty())
            .map(|p| (p.name.clone(), p.new_sha256.clone()))
            .collect();
        let staged_base_dir = work_dir.join("old_images");

        for (wi, wave) in waves.iter().enumerate() {
            println!(
                "[ota-gofile] Delta wave {}/{}: {}",
                wi + 1,
                waves.len(),
                wave.join(" ")
            );
            if staged_base_dir.exists() {
                let _ = fs::remove_dir_all(&staged_base_dir);
            }
            base.extract_partitions(wave, &staged_base_dir, None, None, connections, true)?;
            let patched = target.extract_partitions(
                wave,
                out_dir,
                Some(&staged_base_dir),
                Some(&base_sha_map),
                connections,
                true,
            )?;
            let _ = fs::remove_dir_all(&staged_base_dir);
            total_done += patched.len();
            on_wave(patched)?;
        }
    }

    Ok(total_done)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

#[cfg(unix)]
fn pread_exact(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short pread"));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(windows)]
fn pread_exact(file: &File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short seek_read"));
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(unix)]
fn pwrite_all(file: &File, mut offset: u64, mut data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !data.is_empty() {
        let n = file.write_at(data, offset)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "write_at returned 0"));
        }
        offset += n as u64;
        data = &data[n..];
    }
    Ok(())
}

#[cfg(windows)]
fn pwrite_all(file: &File, mut offset: u64, mut data: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        let n = file.seek_write(data, offset)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "seek_write returned 0"));
        }
        offset += n as u64;
        data = &data[n..];
    }
    Ok(())
}

fn read_src_extents(
    old_file: &File,
    extents: &[Extent],
    block_size: u64,
    src_length: u64,
) -> Result<Vec<u8>> {
    let total_blocks: u64 = extents.iter().map(|e| e.num_blocks).sum();
    let total_bytes = (total_blocks * block_size) as usize;
    let mut buf = vec![0u8; total_bytes];
    let mut cursor = 0usize;
    for ext in extents {
        let len = (ext.num_blocks * block_size) as usize;
        if ext.start_block != SPARSE_HOLE_BLOCK && len > 0 {
            let off = ext.start_block * block_size;
            pread_exact(old_file, off, &mut buf[cursor..cursor + len])
                .with_context(|| format!("failed reading base image block at {}", off))?;
        }
        cursor += len;
    }
    if src_length > 0 && (src_length as usize) < buf.len() {
        buf.truncate(src_length as usize);
    }
    Ok(buf)
}

fn write_dst_extents(
    dst: &File,
    extents: &[Extent],
    block_size: u64,
    out_size: u64,
    data: &[u8],
) -> Result<()> {
    let mut cursor = 0usize;
    for ext in extents {
        if ext.start_block == SPARSE_HOLE_BLOCK {
            cursor += (ext.num_blocks * block_size) as usize;
            continue;
        }
        let byte_off = ext.start_block * block_size;
        let byte_len = (ext.num_blocks * block_size) as usize;
        if byte_off >= out_size {
            cursor += byte_len;
            continue;
        }
        let max_file_span = (out_size - byte_off) as usize;
        let write_cap = byte_len.min(max_file_span);
        let end = (cursor + write_cap).min(data.len());
        if cursor < end {
            pwrite_all(dst, byte_off, &data[cursor..end])?;
        }
        cursor += byte_len;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_op(
    src: &File,
    dst: &File,
    old_file: Option<&File>,
    part_name: &str,
    data_base: u64,
    block_size: u64,
    out_size: u64,
    op: &InstallOp,
    verify_op_hash: bool,
) -> Result<()> {
    if op.dst_extents.is_empty() || matches!(op.op_type, OP_ZERO | OP_DISCARD) {
        return Ok(());
    }

    let read_blob = || -> Result<Vec<u8>> {
        let mut raw = vec![0u8; op.data_length as usize];
        if op.data_length > 0 {
            pread_exact(src, data_base + op.data_offset, &mut raw)
                .with_context(|| format!("failed reading op blob for {}", part_name))?;
        }
        if verify_op_hash && !op.data_sha256.is_empty() {
            let actual = Sha256::digest(&raw);
            if actual.as_slice() != op.data_sha256.as_slice() {
                bail!("operation blob SHA-256 mismatch in {}", part_name);
            }
        }
        Ok(raw)
    };

    let decoded = match op.op_type {
        OP_REPLACE => read_blob()?,
        OP_REPLACE_BZ => {
            let raw = read_blob()?;
            let mut out = Vec::new();
            BzDecoder::new(Cursor::new(raw)).read_to_end(&mut out)?;
            out
        }
        OP_REPLACE_XZ => {
            let raw = read_blob()?;
            let mut out = Vec::new();
            XzDecoder::new(Cursor::new(raw))
                .read_to_end(&mut out)
                .context("xz payload op decode failed")?;
            out
        }
        OP_REPLACE_ZSTD => {
            let raw = read_blob()?;
            let mut out = Vec::new();
            zstd::stream::read::Decoder::new(Cursor::new(raw))?.read_to_end(&mut out)?;
            out
        }
        OP_MOVE | OP_SOURCE_COPY => {
            let old = old_file.ok_or_else(|| anyhow!("missing base image for {}", part_name))?;
            read_src_extents(old, &op.src_extents, block_size, op.src_length)?
        }
        OP_BSDIFF | OP_SOURCE_BSDIFF | OP_BROTLI_BSDIFF => {
            let old = old_file.ok_or_else(|| anyhow!("missing base image for {}", part_name))?;
            let patch = read_blob()?;
            let src_bytes = read_src_extents(old, &op.src_extents, block_size, op.src_length)?;
            bsdiff::apply_patch(&src_bytes, &patch)
                .with_context(|| format!("bspatch failed in {}", part_name))?
        }
        other => bail!("unsupported payload operation {} in {}", other, part_name),
    };

    write_dst_extents(dst, &op.dst_extents, block_size, out_size, &decoded)
}

fn parse_crau_header(hdr: &[u8]) -> Result<(u64, u64, u64)> {
    if hdr.len() < 24 || &hdr[0..4] != CRAU_MAGIC {
        bail!("invalid CrAU payload header");
    }
    let mut cur = Cursor::new(&hdr[4..]);
    let version = cur.read_u64::<BigEndian>()?;
    let manifest_len = cur.read_u64::<BigEndian>()?;
    let meta_sig_len = cur.read_u32::<BigEndian>()? as u64;
    Ok((version, manifest_len, meta_sig_len))
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            bail!("truncated protobuf varint");
        }
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            bail!("protobuf varint overflow");
        }
    }
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|&p| p <= buf.len())
                .context("truncated 64-bit field")?;
        }
        2 => {
            let len = read_varint(buf, pos)? as usize;
            *pos = pos
                .checked_add(len)
                .filter(|&p| p <= buf.len())
                .context("truncated bytes field")?;
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|&p| p <= buf.len())
                .context("truncated 32-bit field")?;
        }
        other => bail!("unsupported protobuf wire type {}", other),
    }
    Ok(())
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|&p| p <= buf.len())
        .context("truncated length-delimited field")?;
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn parse_extent(buf: &[u8]) -> Result<Extent> {
    let mut ext = Extent::default();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 0) => ext.start_block = read_varint(buf, &mut pos)?,
            (2, 0) => ext.num_blocks = read_varint(buf, &mut pos)?,
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok(ext)
}

fn parse_op(buf: &[u8]) -> Result<InstallOp> {
    let mut op = InstallOp::default();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 0) => op.op_type = read_varint(buf, &mut pos)?,
            (2, 0) => op.data_offset = read_varint(buf, &mut pos)?,
            (3, 0) => op.data_length = read_varint(buf, &mut pos)?,
            (4, 2) => op.src_extents.push(parse_extent(read_bytes(buf, &mut pos)?)?),
            (5, 0) => op.src_length = read_varint(buf, &mut pos)?,
            (6, 2) => op.dst_extents.push(parse_extent(read_bytes(buf, &mut pos)?)?),
            (8, 2) => op.data_sha256 = read_bytes(buf, &mut pos)?.to_vec(),
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok(op)
}

fn parse_partition_info(buf: &[u8]) -> Result<(u64, Vec<u8>)> {
    let mut size = 0u64;
    let mut hash = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 0) => size = read_varint(buf, &mut pos)?,
            (2, 2) => hash = read_bytes(buf, &mut pos)?.to_vec(),
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok((size, hash))
}

fn parse_partition(buf: &[u8]) -> Result<PartitionUpdate> {
    let mut part = PartitionUpdate::default();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => {
                part.name = String::from_utf8_lossy(read_bytes(buf, &mut pos)?).to_string();
            }
            (6, 2) => {
                let (sz, h) = parse_partition_info(read_bytes(buf, &mut pos)?)?;
                part.old_size = sz;
                part.old_sha256 = h;
            }
            (7, 2) => {
                let (sz, h) = parse_partition_info(read_bytes(buf, &mut pos)?)?;
                part.new_size = sz;
                part.new_sha256 = h;
            }
            (8, 2) => part.operations.push(parse_op(read_bytes(buf, &mut pos)?)?),
            (10, 2) => part.hash_tree_data_extent = Some(parse_extent(read_bytes(buf, &mut pos)?)?),
            (11, 2) => part.hash_tree_extent = Some(parse_extent(read_bytes(buf, &mut pos)?)?),
            (12, 2) => {
                part.hash_tree_algorithm =
                    String::from_utf8_lossy(read_bytes(buf, &mut pos)?).to_string();
            }
            (13, 2) => part.hash_tree_salt = read_bytes(buf, &mut pos)?.to_vec(),
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok(part)
}

fn write_hash_tree(dst: &File, part: &PartitionUpdate, block_size: u64) -> Result<()> {
    let (Some(data_ext), Some(tree_ext)) =
        (&part.hash_tree_data_extent, &part.hash_tree_extent)
    else {
        return Ok(());
    };
    if data_ext.num_blocks == 0 || tree_ext.num_blocks == 0 {
        return Ok(());
    }
    let alg = if part.hash_tree_algorithm.is_empty() {
        "sha256"
    } else {
        part.hash_tree_algorithm.as_str()
    };
    if !alg.eq_ignore_ascii_case("sha256") {
        bail!("unsupported hash_tree_algorithm '{}' in {}", alg, part.name);
    }

    let bs = block_size as usize;
    let data_start = data_ext.start_block * block_size;
    let data_blocks = data_ext.num_blocks as usize;
    let salt = &part.hash_tree_salt;

    let batch_blocks = 1024usize;
    let mut leaf_digests = vec![0u8; data_blocks * 32];
    let mut blk_off = 0usize;
    while blk_off < data_blocks {
        let count = (data_blocks - blk_off).min(batch_blocks);
        let mut chunk = vec![0u8; count * bs];
        pread_exact(dst, data_start + (blk_off as u64) * block_size, &mut chunk)?;
        let out_slice = &mut leaf_digests[blk_off * 32..(blk_off + count) * 32];
        out_slice
            .par_chunks_exact_mut(32)
            .zip(chunk.par_chunks_exact(bs))
            .for_each(|(digest_out, blk)| {
                let mut h = Sha256::new();
                if !salt.is_empty() {
                    h.update(salt);
                }
                h.update(blk);
                digest_out.copy_from_slice(&h.finalize());
            });
        blk_off += count;
    }

    let pad_to_block = |mut v: Vec<u8>| -> Vec<u8> {
        let rem = v.len() % bs;
        if rem != 0 {
            v.resize(v.len() + (bs - rem), 0);
        }
        v
    };

    let mut levels: Vec<Vec<u8>> = Vec::new();
    let mut cur = pad_to_block(leaf_digests);
    loop {
        let level_blocks = cur.len() / bs;
        levels.push(cur);
        if level_blocks <= 1 {
            break;
        }
        let prev = levels.last().unwrap();
        let next_raw: Vec<u8> = prev
            .par_chunks_exact(bs)
            .flat_map_iter(|blk| {
                let mut h = Sha256::new();
                if !salt.is_empty() {
                    h.update(salt);
                }
                h.update(blk);
                h.finalize()
            })
            .collect();
        cur = pad_to_block(next_raw);
    }

    let expected_tree_bytes = (tree_ext.num_blocks * block_size) as usize;
    let actual_tree_bytes: usize = levels.iter().map(Vec::len).sum();
    if actual_tree_bytes != expected_tree_bytes {
        bail!(
            "hash tree size mismatch for {} (computed {} bytes, manifest expects {})",
            part.name,
            actual_tree_bytes,
            expected_tree_bytes
        );
    }

    let mut write_off = tree_ext.start_block * block_size;
    for level in levels.into_iter().rev() {
        pwrite_all(dst, write_off, &level)?;
        write_off += level.len() as u64;
    }
    Ok(())
}

fn parse_manifest(buf: &[u8]) -> Result<Manifest> {
    let mut block_size = 4096u64;
    let mut minor_version = 0u64;
    let mut partitions = Vec::new();
    let mut pos = 0;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (3, 0) => block_size = read_varint(buf, &mut pos)?,
            (12, 0) => minor_version = read_varint(buf, &mut pos)?,
            (13, 2) => partitions.push(parse_partition(read_bytes(buf, &mut pos)?)?),
            _ => skip_field(buf, &mut pos, wt)?,
        }
    }
    Ok(Manifest {
        block_size,
        minor_version,
        partitions,
    })
}

pub fn format_human_size(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes >= GIB as u64 {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else if bytes >= MIB as u64 {
        format!("{:.2} MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

pub fn copy_buffered<R: Read, W: io::Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    let mut buf = vec![0u8; IO_BUF];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use byteorder::WriteBytesExt;
    use std::io::{BufRead, BufReader as StdBufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_bytes_field(field: u64, data: &[u8], out: &mut Vec<u8>) {
        encode_varint((field << 3) | 2, out);
        encode_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn encode_varint_field(field: u64, val: u64, out: &mut Vec<u8>) {
        encode_varint(field << 3, out);
        encode_varint(val, out);
    }

    fn make_bsdf2_none(old: &[u8], new: &[u8]) -> Vec<u8> {
        let mut ctrl = Vec::new();
        let mut encode_i64 = |v: i64| {
            let mut m = v.unsigned_abs();
            for _ in 0..8 {
                ctrl.push((m & 0xff) as u8);
                m >>= 8;
            }
            if v < 0 {
                let last = ctrl.len() - 1;
                ctrl[last] |= 0x80;
            }
        };
        encode_i64(old.len() as i64);
        encode_i64((new.len() - old.len()) as i64);
        encode_i64(0);

        let diff: Vec<u8> = old
            .iter()
            .zip(new.iter())
            .map(|(o, n)| n.wrapping_sub(*o))
            .collect();
        let extra = &new[old.len()..];

        let mut p = Vec::new();
        p.extend_from_slice(b"BSDF2");
        p.extend_from_slice(&[0, 0, 0]);
        p.extend_from_slice(&(ctrl.len() as i64).to_le_bytes());
        p.extend_from_slice(&(diff.len() as i64).to_le_bytes());
        p.extend_from_slice(&(new.len() as i64).to_le_bytes());
        p.extend_from_slice(&ctrl);
        p.extend_from_slice(&diff);
        p.extend_from_slice(extra);
        p
    }

    #[test]
    fn extracts_full_and_delta_from_remote_stored_zip_with_sha256_verification() {
        let dir = TempDir::new().unwrap();

        let mut old_boot = vec![0x11u8; 4096];
        old_boot.extend_from_slice(&[0x22u8; 4096]);
        let old_vendor = vec![0xAAu8; 4096];

        let mut new_boot = vec![0x11u8; 4096];
        new_boot.extend_from_slice(&[0x33u8; 4096]);

        let patch_bytes = make_bsdf2_none(&old_boot[4096..8192], &new_boot[4096..8192]);

        struct TestPart<'a>(&'a str, &'a [u8], &'a [u8], Vec<InstallOp>);
        let build_zip = |parts: Vec<TestPart<'_>>| -> Vec<u8> {
            let mut blob = Vec::new();
            let mut man = Vec::new();
            encode_varint_field(3, 4096, &mut man);
            encode_varint_field(12, 9, &mut man);

            for TestPart(name, old_img, new_img, mut ops) in parts {
                let mut part = Vec::new();
                encode_bytes_field(1, name.as_bytes(), &mut part);

                if !old_img.is_empty() {
                    let mut info = Vec::new();
                    encode_varint_field(1, old_img.len() as u64, &mut info);
                    encode_bytes_field(2, Sha256::digest(old_img).as_slice(), &mut info);
                    encode_bytes_field(6, &info, &mut part);
                }

                let mut ninfo = Vec::new();
                encode_varint_field(1, new_img.len() as u64, &mut ninfo);
                encode_bytes_field(2, Sha256::digest(new_img).as_slice(), &mut ninfo);
                encode_bytes_field(7, &ninfo, &mut part);

                for op in &mut ops {
                    let mut op_pb = Vec::new();
                    encode_varint_field(1, op.op_type, &mut op_pb);
                    if !op.data_sha256.is_empty() {
                        let start = blob.len() as u64;
                        blob.extend_from_slice(&op.data_sha256);
                        let sha = Sha256::digest(&op.data_sha256).to_vec();
                        encode_varint_field(2, start, &mut op_pb);
                        encode_varint_field(3, op.data_sha256.len() as u64, &mut op_pb);
                        encode_bytes_field(8, &sha, &mut op_pb);
                    }
                    for s in &op.src_extents {
                        let mut ep = Vec::new();
                        encode_varint_field(1, s.start_block, &mut ep);
                        encode_varint_field(2, s.num_blocks, &mut ep);
                        encode_bytes_field(4, &ep, &mut op_pb);
                    }
                    for d in &op.dst_extents {
                        let mut ep = Vec::new();
                        encode_varint_field(1, d.start_block, &mut ep);
                        encode_varint_field(2, d.num_blocks, &mut ep);
                        encode_bytes_field(6, &ep, &mut op_pb);
                    }
                    encode_bytes_field(8, &op_pb, &mut part);
                }
                encode_bytes_field(13, &part, &mut man);
            }

            let mut payload = Vec::new();
            payload.extend_from_slice(CRAU_MAGIC);
            payload.write_u64::<BigEndian>(2).unwrap();
            payload.write_u64::<BigEndian>(man.len() as u64).unwrap();
            payload.write_u32::<BigEndian>(0).unwrap();
            payload.extend_from_slice(&man);
            payload.extend_from_slice(&blob);

            let mut cur = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut cur);
                zw.start_file(
                    "payload.bin",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
                zw.write_all(&payload).unwrap();
                zw.finish().unwrap();
            }
            cur.into_inner()
        };

        let base_zip = build_zip(vec![
            TestPart(
                "boot",
                &[],
                &old_boot,
                vec![InstallOp {
                    op_type: OP_REPLACE_ZSTD,
                    dst_extents: vec![Extent {
                        start_block: 0,
                        num_blocks: 2,
                    }],
                    data_sha256: zstd::encode_all(Cursor::new(&old_boot), 1).unwrap(),
                    ..Default::default()
                }],
            ),
            TestPart(
                "vendor",
                &[],
                &old_vendor,
                vec![InstallOp {
                    op_type: OP_REPLACE,
                    dst_extents: vec![Extent {
                        start_block: 0,
                        num_blocks: 1,
                    }],
                    data_sha256: old_vendor.clone(),
                    ..Default::default()
                }],
            ),
        ]);

        let delta_zip = build_zip(vec![TestPart(
            "boot",
            &old_boot,
            &new_boot,
            vec![
                InstallOp {
                    op_type: OP_SOURCE_COPY,
                    src_extents: vec![Extent {
                        start_block: 0,
                        num_blocks: 1,
                    }],
                    dst_extents: vec![Extent {
                        start_block: 0,
                        num_blocks: 1,
                    }],
                    ..Default::default()
                },
                InstallOp {
                    op_type: OP_BROTLI_BSDIFF,
                    src_extents: vec![Extent {
                        start_block: 1,
                        num_blocks: 1,
                    }],
                    dst_extents: vec![Extent {
                        start_block: 1,
                        num_blocks: 1,
                    }],
                    data_sha256: patch_bytes,
                    ..Default::default()
                },
            ],
        )]);

        let zips = Arc::new((base_zip, delta_zip));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let z_srv = Arc::clone(&zips);

        let srv = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let data_pair = Arc::clone(&z_srv);
                        thread::spawn(move || {
                            let mut reader = StdBufReader::new(stream.try_clone().unwrap());
                            let mut first = String::new();
                            if reader.read_line(&mut first).is_err() {
                                return;
                            }
                            let is_head = first.starts_with("HEAD ");
                            let is_base = first.contains("/base.zip");
                            let d = if is_base {
                                &data_pair.0
                            } else {
                                &data_pair.1
                            };
                            let mut range_hdr = None;
                            loop {
                                let mut line = String::new();
                                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n"
                                {
                                    break;
                                }
                                if let Some(v) = line.strip_prefix("Range:") {
                                    range_hdr = Some(v.trim().to_string());
                                }
                            }
                            let total = d.len();
                            if is_head {
                                let hdr = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                                    total
                                );
                                let _ = stream.write_all(hdr.as_bytes());
                            } else if let Some(rh) =
                                range_hdr.and_then(|s| s.strip_prefix("bytes=").map(String::from))
                            {
                                let mut parts = rh.split('-');
                                let s: usize = parts.next().unwrap_or("0").parse().unwrap_or(0);
                                let e: usize = parts
                                    .next()
                                    .unwrap_or("")
                                    .parse()
                                    .unwrap_or(total - 1)
                                    .min(total - 1);
                                let slice = &d[s..=e];
                                let hdr = format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nConnection: close\r\n\r\n",
                                    slice.len(),
                                    s,
                                    e,
                                    total
                                );
                                let _ = stream.write_all(hdr.as_bytes());
                                let _ = stream.write_all(slice);
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let work = dir.path().join("work");
        let base_dir = dir.path().join("base");
        let out_dir = dir.path().join("out");

        let base_opened =
            OpenedOta::open(&format!("http://{}/base.zip", addr), &work, 4).unwrap();
        let base_extracted = base_opened
            .extract_partitions(&["boot".to_string()], &base_dir, None, None, 4, true)
            .unwrap();
        assert_eq!(base_extracted.len(), 1);

        let delta_opened =
            OpenedOta::open(&format!("http://{}/delta.zip", addr), &work, 4).unwrap();
        let patched = delta_opened
            .extract_partitions(&["boot".to_string()], &out_dir, Some(&base_dir), None, 4, true)
            .unwrap();

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();

        assert_eq!(fs::read(&patched[0].1).unwrap(), new_boot);
    }

    #[test]
    fn regenerates_two_level_dm_verity_hash_tree() {
        use std::io::Write as _;
        let dir = TempDir::new().unwrap();
        let img_path = dir.path().join("verity.img");
        let bs = 4096usize;
        let data_blocks = 130usize;
        let l0_blocks = 2usize;
        let l1_blocks = 1usize;
        let total_blocks = data_blocks + l1_blocks + l0_blocks;

        let mut data = vec![0u8; data_blocks * bs];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 31) % 251) as u8;
        }
        let salt = vec![0x5Au8; 32];

        let hash_level = |buf: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            for blk in buf.chunks_exact(bs) {
                let mut h = Sha256::new();
                h.update(&salt);
                h.update(blk);
                out.extend_from_slice(&h.finalize());
            }
            let rem = out.len() % bs;
            if rem != 0 {
                out.resize(out.len() + (bs - rem), 0);
            }
            out
        };
        let l0 = hash_level(&data);
        let l1 = hash_level(&l0);
        assert_eq!(l0.len(), l0_blocks * bs);
        assert_eq!(l1.len(), l1_blocks * bs);

        let mut expected_img = Vec::with_capacity(total_blocks * bs);
        expected_img.extend_from_slice(&data);
        expected_img.extend_from_slice(&l1);
        expected_img.extend_from_slice(&l0);

        {
            let mut f = File::create(&img_path).unwrap();
            f.write_all(&data).unwrap();
            f.set_len((total_blocks * bs) as u64).unwrap();
        }

        let part = PartitionUpdate {
            name: "odm".to_string(),
            new_size: (total_blocks * bs) as u64,
            hash_tree_data_extent: Some(Extent {
                start_block: 0,
                num_blocks: data_blocks as u64,
            }),
            hash_tree_extent: Some(Extent {
                start_block: data_blocks as u64,
                num_blocks: (l0_blocks + l1_blocks) as u64,
            }),
            hash_tree_algorithm: "sha256".to_string(),
            hash_tree_salt: salt,
            ..Default::default()
        };

        let dst = OpenOptions::new().read(true).write(true).open(&img_path).unwrap();
        write_hash_tree(&dst, &part, bs as u64).unwrap();
        dst.sync_all().unwrap();
        drop(dst);

        assert_eq!(fs::read(&img_path).unwrap(), expected_img);
    }

    #[test]
    fn verifies_delta_old_sha256_over_old_size_prefix_with_padding() {
        let dir = TempDir::new().unwrap();
        let old_dir = dir.path().join("old");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&old_dir).unwrap();

        let real_lk = vec![0x4Cu8; 8192];
        let mut padded_lk = real_lk.clone();
        padded_lk.extend_from_slice(&[0u8; 4096]);
        fs::write(old_dir.join("lk.img"), &padded_lk).unwrap();

        let mut new_lk = vec![0x4Cu8; 4096];
        new_lk.extend_from_slice(&[0x55u8; 4096]);
        let patch = make_bsdf2_none(&real_lk[4096..8192], &new_lk[4096..8192]);

        let mut man = Vec::new();
        encode_varint_field(3, 4096, &mut man);
        encode_varint_field(12, 9, &mut man);
        let mut part = Vec::new();
        encode_bytes_field(1, b"lk", &mut part);
        let mut oinfo = Vec::new();
        encode_varint_field(1, real_lk.len() as u64, &mut oinfo);
        encode_bytes_field(2, Sha256::digest(&real_lk).as_slice(), &mut oinfo);
        encode_bytes_field(6, &oinfo, &mut part);
        let mut ninfo = Vec::new();
        encode_varint_field(1, new_lk.len() as u64, &mut ninfo);
        encode_bytes_field(2, Sha256::digest(&new_lk).as_slice(), &mut ninfo);
        encode_bytes_field(7, &ninfo, &mut part);

        let mut op0 = Vec::new();
        encode_varint_field(1, OP_SOURCE_COPY, &mut op0);
        let mut s0 = Vec::new();
        encode_varint_field(1, 0, &mut s0);
        encode_varint_field(2, 1, &mut s0);
        encode_bytes_field(4, &s0, &mut op0);
        encode_bytes_field(6, &s0, &mut op0);
        encode_bytes_field(8, &op0, &mut part);

        let mut op1 = Vec::new();
        encode_varint_field(1, OP_BROTLI_BSDIFF, &mut op1);
        encode_varint_field(2, 0, &mut op1);
        encode_varint_field(3, patch.len() as u64, &mut op1);
        let mut s1 = Vec::new();
        encode_varint_field(1, 1, &mut s1);
        encode_varint_field(2, 1, &mut s1);
        encode_bytes_field(4, &s1, &mut op1);
        encode_bytes_field(6, &s1, &mut op1);
        encode_bytes_field(8, Sha256::digest(&patch).as_slice(), &mut op1);
        encode_bytes_field(8, &op1, &mut part);
        encode_bytes_field(13, &part, &mut man);

        let mut payload = Vec::new();
        payload.extend_from_slice(CRAU_MAGIC);
        payload.write_u64::<BigEndian>(2).unwrap();
        payload.write_u64::<BigEndian>(man.len() as u64).unwrap();
        payload.write_u32::<BigEndian>(0).unwrap();
        payload.extend_from_slice(&man);
        payload.extend_from_slice(&patch);

        let p_path = dir.path().join("delta_payload.bin");
        fs::write(&p_path, payload).unwrap();

        let opened = OpenedOta::open_local(&p_path, false).unwrap();
        let res = opened
            .extract_partitions(&["lk".to_string()], &out_dir, Some(&old_dir), None, 2, true)
            .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(fs::read(out_dir.join("lk.img")).unwrap(), new_lk);
    }
}
