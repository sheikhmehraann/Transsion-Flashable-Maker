use crate::sparse::SparseView;
use anyhow::{Context, Result, bail};
use byteorder::{LittleEndian, ReadBytesExt};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};

const LP_GEOMETRY_MAGIC: u32 = 0x616c_4467;
const LP_HEADER_MAGIC: u32 = 0x414c_5030;
const LP_SECTOR_SIZE: u64 = 512;
const LP_TARGET_LINEAR: u32 = 0;
const LP_TARGET_ZERO: u32 = 1;
const LP_GEOMETRY_SIZE: u64 = 4096;
const LP_RESERVED_BYTES: u64 = 4096;

#[derive(Clone, Debug)]
pub struct LpExtent {
    pub num_sectors: u64,
    pub target_type: u32,
    pub target_data: u64,
}

#[derive(Clone, Debug)]
pub struct LpPartition {
    pub name: String,
    pub base_name: String,
    pub extents: Vec<LpExtent>,
    pub size_bytes: u64,
}

#[derive(Debug)]
struct Geometry {
    metadata_max_size: u64,
    metadata_slot_count: u32,
    metadata_base_offset: u64,
}

struct TableDesc {
    offset: usize,
    num_entries: usize,
    entry_size: usize,
}

fn read_geometry_at(view: &SparseView, offset: u64, metadata_base_offset: u64) -> Option<Geometry> {
    if offset + 56 > view.virtual_size() {
        return None;
    }
    let mut head = [0u8; 56];
    view.read_at(offset, &mut head).ok()?;
    let magic = u32::from_le_bytes(head[0..4].try_into().ok()?);
    if magic != LP_GEOMETRY_MAGIC {
        return None;
    }
    let struct_size = u32::from_le_bytes(head[4..8].try_into().ok()?) as usize;
    if !(52..=4096).contains(&struct_size) {
        return None;
    }
    let mut full = vec![0u8; struct_size];
    view.read_at(offset, &mut full).ok()?;
    let expected_sum = full[8..40].to_vec();
    full[8..40].fill(0);
    let actual = Sha256::digest(&full);
    if actual.as_slice() != expected_sum.as_slice() {
        return None;
    }

    let metadata_max_size = u32::from_le_bytes(full[40..44].try_into().ok()?) as u64;
    let metadata_slot_count = u32::from_le_bytes(full[44..48].try_into().ok()?);
    if metadata_max_size < 256 || metadata_slot_count == 0 {
        return None;
    }

    Some(Geometry {
        metadata_max_size,
        metadata_slot_count,
        metadata_base_offset,
    })
}

fn locate_geometry(view: &SparseView) -> Result<Geometry> {
    let candidates = [
        (LP_RESERVED_BYTES, LP_RESERVED_BYTES + LP_GEOMETRY_SIZE * 2),
        (LP_RESERVED_BYTES + LP_GEOMETRY_SIZE, LP_RESERVED_BYTES + LP_GEOMETRY_SIZE * 2),
        (0, LP_GEOMETRY_SIZE * 2),
        (LP_GEOMETRY_SIZE, LP_GEOMETRY_SIZE * 2),
    ];
    for (geom_off, meta_off) in candidates {
        if let Some(g) = read_geometry_at(view, geom_off, meta_off) {
            return Ok(g);
        }
    }
    bail!("valid Android LP geometry not found in super image");
}

fn read_table_desc(cur: &mut Cursor<&[u8]>) -> Result<TableDesc> {
    Ok(TableDesc {
        offset: cur.read_u32::<LittleEndian>()? as usize,
        num_entries: cur.read_u32::<LittleEndian>()? as usize,
        entry_size: cur.read_u32::<LittleEndian>()? as usize,
    })
}

fn parse_metadata_slot(view: &SparseView, slot_offset: u64, max_size: u64) -> Option<Vec<LpPartition>> {
    if slot_offset + 128 > view.virtual_size() {
        return None;
    }
    let mut probe = [0u8; 128];
    view.read_at(slot_offset, &mut probe).ok()?;
    let magic = u32::from_le_bytes(probe[0..4].try_into().ok()?);
    if magic != LP_HEADER_MAGIC {
        return None;
    }
    let header_size = u32::from_le_bytes(probe[8..12].try_into().ok()?) as usize;
    let tables_size = u32::from_le_bytes(probe[44..48].try_into().ok()?) as usize;
    if header_size < 128 || (header_size as u64 + tables_size as u64) > max_size {
        return None;
    }

    let mut hdr = vec![0u8; header_size];
    view.read_at(slot_offset, &mut hdr).ok()?;
    let expected_hdr_sum = hdr[12..44].to_vec();
    let expected_tbl_sum = hdr[48..80].to_vec();
    hdr[12..44].fill(0);
    if Sha256::digest(&hdr).as_slice() != expected_hdr_sum.as_slice() {
        return None;
    }

    let mut tables = vec![0u8; tables_size];
    view.read_at(slot_offset + header_size as u64, &mut tables).ok()?;
    if Sha256::digest(&tables).as_slice() != expected_tbl_sum.as_slice() {
        return None;
    }

    let mut cur = Cursor::new(&hdr[80..]);
    let parts_desc = read_table_desc(&mut cur).ok()?;
    let exts_desc = read_table_desc(&mut cur).ok()?;

    if parts_desc.entry_size < 52 || exts_desc.entry_size < 24 {
        return None;
    }

    let mut all_extents = Vec::with_capacity(exts_desc.num_entries);
    for i in 0..exts_desc.num_entries {
        let base = exts_desc.offset + i * exts_desc.entry_size;
        if base + 24 > tables.len() {
            return None;
        }
        let mut ec = Cursor::new(&tables[base..base + 24]);
        let num_sectors = ec.read_u64::<LittleEndian>().ok()?;
        let target_type = ec.read_u32::<LittleEndian>().ok()?;
        let target_data = ec.read_u64::<LittleEndian>().ok()?;
        all_extents.push(LpExtent {
            num_sectors,
            target_type,
            target_data,
        });
    }

    let mut partitions = Vec::with_capacity(parts_desc.num_entries);
    for i in 0..parts_desc.num_entries {
        let base = parts_desc.offset + i * parts_desc.entry_size;
        if base + 52 > tables.len() {
            return None;
        }
        let mut pc = Cursor::new(&tables[base..base + 52]);
        let mut name_raw = [0u8; 36];
        pc.read_exact(&mut name_raw).ok()?;
        let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(36);
        let name = String::from_utf8_lossy(&name_raw[..nul]).to_string();
        let _attrs = pc.read_u32::<LittleEndian>().ok()?;
        let first_ext = pc.read_u32::<LittleEndian>().ok()? as usize;
        let num_exts = pc.read_u32::<LittleEndian>().ok()? as usize;

        if num_exts == 0 || first_ext + num_exts > all_extents.len() {
            continue;
        }
        let extents = all_extents[first_ext..first_ext + num_exts].to_vec();
        let size_bytes: u64 = extents.iter().map(|e| e.num_sectors * LP_SECTOR_SIZE).sum();
        if size_bytes == 0 {
            continue;
        }

        let base_name = name
            .strip_suffix("_a")
            .or_else(|| name.strip_suffix("_b"))
            .unwrap_or(&name)
            .to_string();
        partitions.push(LpPartition {
            name,
            base_name,
            extents,
            size_bytes,
        });
    }

    Some(partitions)
}

pub fn read_super_partitions(view: &SparseView) -> Result<Vec<LpPartition>> {
    let geom = locate_geometry(view)?;
    let primary_block = geom.metadata_max_size * geom.metadata_slot_count as u64;
    let bases = [geom.metadata_base_offset, geom.metadata_base_offset + primary_block];

    for base in bases {
        for slot in 0..geom.metadata_slot_count {
            let off = base + slot as u64 * geom.metadata_max_size;
            if let Some(parts) = parse_metadata_slot(view, off, geom.metadata_max_size)
                && !parts.is_empty()
            {
                return Ok(parts);
            }
        }
    }
    bail!("no populated LP metadata slot found in super image");
}

pub fn partition_has_nonzero(view: &SparseView, part: &LpPartition) -> Result<bool> {
    for ext in &part.extents {
        if ext.target_type == LP_TARGET_LINEAR {
            let off = ext.target_data * LP_SECTOR_SIZE;
            let len = ext.num_sectors * LP_SECTOR_SIZE;
            if view.range_has_nonzero(off, len)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub fn extract_partition_to(view: &SparseView, part: &LpPartition, dest: &Path) -> Result<u64> {
    let mut out = BufWriter::with_capacity(
        1024 * 1024,
        File::create(dest).with_context(|| format!("failed to create {}", dest.display()))?,
    );
    let zeros = vec![0u8; 1024 * 1024];
    for ext in &part.extents {
        let len = ext.num_sectors * LP_SECTOR_SIZE;
        match ext.target_type {
            LP_TARGET_LINEAR => {
                view.copy_range_to(ext.target_data * LP_SECTOR_SIZE, len, &mut out)?;
            }
            LP_TARGET_ZERO => {
                let mut left = len;
                while left > 0 {
                    let n = (left as usize).min(zeros.len());
                    out.write_all(&zeros[..n])?;
                    left -= n as u64;
                }
            }
            other => bail!("unsupported LP extent target_type {}", other),
        }
    }
    out.flush()?;
    Ok(part.size_bytes)
}

pub fn unpack_super(
    super_path: &Path,
    out_dir: &Path,
    skip_zero_stubs: bool,
) -> Result<Vec<(String, PathBuf, u64)>> {
    fs::create_dir_all(out_dir)?;
    let view = SparseView::open(super_path)?;
    let parts = read_super_partitions(&view)?;

    let results: Vec<Option<(String, PathBuf, u64)>> = parts
        .par_iter()
        .map(|part| -> Result<Option<(String, PathBuf, u64)>> {
            if skip_zero_stubs && !partition_has_nonzero(&view, part)? {
                return Ok(None);
            }
            let out_path = out_dir.join(format!("{}.img", part.base_name));
            let sz = extract_partition_to(&view, part, &out_path)?;
            Ok(Some((part.base_name.clone(), out_path, sz)))
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(results.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sparse::SPARSE_MAGIC;
    use byteorder::WriteBytesExt;
    use tempfile::TempDir;

    fn build_synthetic_super(raw_size: usize) -> Vec<u8> {
        let mut buf = vec![0u8; raw_size];

        // Geometry at offset 4096 (52 bytes)
        let mut geom = vec![0u8; 52];
        geom[0..4].copy_from_slice(&LP_GEOMETRY_MAGIC.to_le_bytes());
        geom[4..8].copy_from_slice(&52u32.to_le_bytes());
        geom[40..44].copy_from_slice(&65536u32.to_le_bytes());
        geom[44..48].copy_from_slice(&2u32.to_le_bytes());
        geom[48..52].copy_from_slice(&1u32.to_le_bytes());
        let gsum = Sha256::digest(&geom);
        geom[8..40].copy_from_slice(&gsum);
        buf[4096..4096 + 52].copy_from_slice(&geom);

        // Two partitions: system_a (8 sectors at sector 2048 = 1 MiB) and vendor_a (8 zero sectors)
        let mut tables = Vec::new();
        let mut write_part = |name: &str, first_ext: u32, num_exts: u32| {
            let mut n = [0u8; 36];
            n[..name.len()].copy_from_slice(name.as_bytes());
            tables.extend_from_slice(&n);
            tables.write_u32::<LittleEndian>(1).unwrap();
            tables.write_u32::<LittleEndian>(first_ext).unwrap();
            tables.write_u32::<LittleEndian>(num_exts).unwrap();
            tables.write_u32::<LittleEndian>(0).unwrap();
        };
        write_part("system_a", 0, 1);
        write_part("vendor_a", 1, 1);

        let exts_off = tables.len() as u32;
        // Extent 0: LINEAR 8 sectors from sector 2048
        tables.write_u64::<LittleEndian>(8).unwrap();
        tables.write_u32::<LittleEndian>(LP_TARGET_LINEAR).unwrap();
        tables.write_u64::<LittleEndian>(2048).unwrap();
        tables.write_u32::<LittleEndian>(0).unwrap();
        // Extent 1: LINEAR 8 sectors from sector 2056 (all zero)
        tables.write_u64::<LittleEndian>(8).unwrap();
        tables.write_u32::<LittleEndian>(LP_TARGET_LINEAR).unwrap();
        tables.write_u64::<LittleEndian>(2056).unwrap();
        tables.write_u32::<LittleEndian>(0).unwrap();

        let tbl_sum = Sha256::digest(&tables);
        let mut hdr = vec![0u8; 256];
        hdr[0..4].copy_from_slice(&LP_HEADER_MAGIC.to_le_bytes());
        hdr[4..6].copy_from_slice(&10u16.to_le_bytes());
        hdr[6..8].copy_from_slice(&0u16.to_le_bytes());
        hdr[8..12].copy_from_slice(&256u32.to_le_bytes());
        hdr[44..48].copy_from_slice(&(tables.len() as u32).to_le_bytes());
        hdr[48..80].copy_from_slice(&tbl_sum);
        // partitions desc
        hdr[80..84].copy_from_slice(&0u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&2u32.to_le_bytes());
        hdr[88..92].copy_from_slice(&52u32.to_le_bytes());
        // extents desc
        hdr[92..96].copy_from_slice(&exts_off.to_le_bytes());
        hdr[96..100].copy_from_slice(&2u32.to_le_bytes());
        hdr[100..104].copy_from_slice(&24u32.to_le_bytes());
        let hsum = Sha256::digest(&hdr);
        hdr[12..44].copy_from_slice(&hsum);

        buf[12288..12288 + 256].copy_from_slice(&hdr);
        buf[12288 + 256..12288 + 256 + tables.len()].copy_from_slice(&tables);

        // Payload for system_a at 1 MiB
        buf[2048 * 512..2048 * 512 + 4096].fill(0x5C);
        buf
    }

    #[test]
    fn unpacks_sparse_super_and_skips_zero_stub() {
        let dir = TempDir::new().unwrap();
        let raw = build_synthetic_super(2 * 1024 * 1024);
        let blk = 4096u32;
        let blks = (raw.len() as u32) / blk;
        let mut sp = Vec::new();
        sp.write_u32::<LittleEndian>(SPARSE_MAGIC).unwrap();
        sp.write_u16::<LittleEndian>(1).unwrap();
        sp.write_u16::<LittleEndian>(0).unwrap();
        sp.write_u16::<LittleEndian>(28).unwrap();
        sp.write_u16::<LittleEndian>(12).unwrap();
        sp.write_u32::<LittleEndian>(blk).unwrap();
        sp.write_u32::<LittleEndian>(blks).unwrap();
        sp.write_u32::<LittleEndian>(1).unwrap();
        sp.write_u32::<LittleEndian>(0).unwrap();
        sp.write_u16::<LittleEndian>(0xcac1).unwrap();
        sp.write_u16::<LittleEndian>(0).unwrap();
        sp.write_u32::<LittleEndian>(blks).unwrap();
        sp.write_u32::<LittleEndian>(12 + raw.len() as u32).unwrap();
        sp.extend_from_slice(&raw);

        let sp_path = dir.path().join("super.img");
        fs::write(&sp_path, sp).unwrap();

        let out_dir = dir.path().join("out");
        let extracted = unpack_super(&sp_path, &out_dir, true).unwrap();
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].0, "system");
        assert_eq!(fs::read(out_dir.join("system.img")).unwrap(), vec![0x5C; 4096]);
        assert!(!out_dir.join("vendor.img").exists());
    }
}
