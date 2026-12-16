use anyhow::{Context, Result, anyhow, bail};
use byteorder::{LittleEndian, ReadBytesExt};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const SPARSE_MAGIC: u32 = 0xed26_ff3a;
const CHUNK_RAW: u16 = 0xcac1;
const CHUNK_FILL: u16 = 0xcac2;
const CHUNK_DONT_CARE: u16 = 0xcac3;
const CHUNK_CRC32: u16 = 0xcac4;
const IO_BUF: usize = 1024 * 1024;

#[derive(Clone, Debug)]
enum SpanKind {
    Raw { file_offset: u64 },
    Fill([u8; 4]),
    Zero,
}

#[derive(Clone, Debug)]
struct SparseSpan {
    virt_start: u64,
    virt_end: u64,
    kind: SpanKind,
}

pub struct SparseView {
    file: File,
    virtual_size: u64,
    is_sparse: bool,
    spans: Vec<SparseSpan>,
}

#[cfg(unix)]
fn pread_exact(file: &File, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.read_at(buf, offset)?;
        if n == 0 {
            bail!("unexpected EOF during pread at {}", offset);
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

#[cfg(windows)]
fn pread_exact(file: &File, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            bail!("unexpected EOF during seek_read at {}", offset);
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

impl SparseView {
    pub fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
        let file_len = file.metadata()?.len();
        let mut magic_buf = [0u8; 4];
        if file_len < 28 || file.read_exact(&mut magic_buf).is_err() || u32::from_le_bytes(magic_buf) != SPARSE_MAGIC {
            return Ok(Self {
                file,
                virtual_size: file_len,
                is_sparse: false,
                spans: vec![SparseSpan {
                    virt_start: 0,
                    virt_end: file_len,
                    kind: SpanKind::Raw { file_offset: 0 },
                }],
            });
        }

        let major = file.read_u16::<LittleEndian>()?;
        let _minor = file.read_u16::<LittleEndian>()?;
        let file_hdr_sz = file.read_u16::<LittleEndian>()? as u64;
        let chunk_hdr_sz = file.read_u16::<LittleEndian>()? as u64;
        let blk_sz = file.read_u32::<LittleEndian>()? as u64;
        let total_blks = file.read_u32::<LittleEndian>()? as u64;
        let total_chunks = file.read_u32::<LittleEndian>()?;
        let _checksum = file.read_u32::<LittleEndian>()?;

        if major != 1 || blk_sz == 0 || file_hdr_sz < 28 || chunk_hdr_sz < 12 {
            bail!("invalid sparse header in {}", path.display());
        }

        let mut file_pos = file_hdr_sz;
        file.seek(SeekFrom::Start(file_pos))?;
        let mut virt_pos = 0u64;
        let mut spans = Vec::with_capacity(total_chunks as usize);

        for _ in 0..total_chunks {
            let chunk_type = file.read_u16::<LittleEndian>()?;
            let _reserved = file.read_u16::<LittleEndian>()?;
            let chunk_blks = file.read_u32::<LittleEndian>()? as u64;
            let total_sz = file.read_u32::<LittleEndian>()? as u64;

            let payload_off = file_pos + chunk_hdr_sz;
            let payload_sz = total_sz
                .checked_sub(chunk_hdr_sz)
                .ok_or_else(|| anyhow!("corrupt sparse chunk size"))?;
            let virt_len = chunk_blks
                .checked_mul(blk_sz)
                .ok_or_else(|| anyhow!("sparse chunk overflow"))?;

            match chunk_type {
                CHUNK_RAW => {
                    if payload_sz != virt_len {
                        bail!("sparse raw chunk length mismatch");
                    }
                    spans.push(SparseSpan {
                        virt_start: virt_pos,
                        virt_end: virt_pos + virt_len,
                        kind: SpanKind::Raw {
                            file_offset: payload_off,
                        },
                    });
                    virt_pos += virt_len;
                }
                CHUNK_FILL => {
                    if payload_sz != 4 {
                        bail!("sparse fill payload must be 4 bytes");
                    }
                    let mut pat = [0u8; 4];
                    pread_exact(&file, payload_off, &mut pat)?;
                    let kind = if pat == [0, 0, 0, 0] {
                        SpanKind::Zero
                    } else {
                        SpanKind::Fill(pat)
                    };
                    spans.push(SparseSpan {
                        virt_start: virt_pos,
                        virt_end: virt_pos + virt_len,
                        kind,
                    });
                    virt_pos += virt_len;
                }
                CHUNK_DONT_CARE => {
                    spans.push(SparseSpan {
                        virt_start: virt_pos,
                        virt_end: virt_pos + virt_len,
                        kind: SpanKind::Zero,
                    });
                    virt_pos += virt_len;
                }
                CHUNK_CRC32 => {}
                other => bail!("unknown sparse chunk 0x{:04x}", other),
            }

            file_pos += total_sz;
            file.seek(SeekFrom::Start(file_pos))?;
        }

        let virtual_size = total_blks.saturating_mul(blk_sz).max(virt_pos);
        Ok(Self {
            file,
            virtual_size,
            is_sparse: true,
            spans,
        })
    }

    pub fn is_sparse(&self) -> bool {
        self.is_sparse
    }

    pub fn virtual_size(&self) -> u64 {
        self.virtual_size
    }

    pub fn read_at(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        if offset.saturating_add(buf.len() as u64) > self.virtual_size {
            bail!(
                "read out of virtual bounds: {} + {} > {}",
                offset,
                buf.len(),
                self.virtual_size
            );
        }

        while !buf.is_empty() {
            let idx = self
                .spans
                .partition_point(|s| s.virt_end <= offset);
            if idx >= self.spans.len() || self.spans[idx].virt_start > offset {
                buf.fill(0);
                return Ok(());
            }
            let span = &self.spans[idx];
            let avail = (span.virt_end - offset) as usize;
            let n = avail.min(buf.len());
            let rel = offset - span.virt_start;

            match &span.kind {
                SpanKind::Zero => buf[..n].fill(0),
                SpanKind::Fill(pat) => {
                    for (i, b) in buf[..n].iter_mut().enumerate() {
                        *b = pat[((rel as usize) + i) & 3];
                    }
                }
                SpanKind::Raw { file_offset } => {
                    pread_exact(&self.file, file_offset + rel, &mut buf[..n])?;
                }
            }

            offset += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub fn range_has_nonzero(&self, mut offset: u64, mut len: u64) -> Result<bool> {
        let mut scratch = vec![0u8; IO_BUF];
        while len > 0 {
            let idx = self.spans.partition_point(|s| s.virt_end <= offset);
            if idx >= self.spans.len() {
                return Ok(false);
            }
            let span = &self.spans[idx];
            if span.virt_start > offset {
                let gap = (span.virt_start - offset).min(len);
                offset += gap;
                len -= gap;
                continue;
            }
            let step = (span.virt_end - offset).min(len);
            match &span.kind {
                SpanKind::Zero => {
                    offset += step;
                    len -= step;
                }
                SpanKind::Fill(pat) => {
                    if *pat != [0, 0, 0, 0] {
                        return Ok(true);
                    }
                    offset += step;
                    len -= step;
                }
                SpanKind::Raw { file_offset } => {
                    let mut left = step;
                    let mut cur = file_offset + (offset - span.virt_start);
                    while left > 0 {
                        let n = (left as usize).min(scratch.len());
                        pread_exact(&self.file, cur, &mut scratch[..n])?;
                        if scratch[..n].iter().any(|&b| b != 0) {
                            return Ok(true);
                        }
                        cur += n as u64;
                        left -= n as u64;
                    }
                    offset += step;
                    len -= step;
                }
            }
        }
        Ok(false)
    }

    pub fn copy_range_to<W: Write>(&self, mut offset: u64, mut len: u64, writer: &mut W) -> Result<()> {
        let mut buf = vec![0u8; IO_BUF];
        while len > 0 {
            let n = (len as usize).min(buf.len());
            self.read_at(offset, &mut buf[..n])?;
            writer.write_all(&buf[..n])?;
            offset += n as u64;
            len -= n as u64;
        }
        Ok(())
    }
}

pub fn is_sparse_file(path: &Path) -> Result<bool> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return Ok(false);
    }
    Ok(u32::from_le_bytes(magic) == SPARSE_MAGIC)
}

pub fn unsparse_in_place(path: &Path) -> Result<bool> {
    if !is_sparse_file(path)? {
        return Ok(false);
    }
    let view = SparseView::open(path)?;
    let tmp = path.with_extension("raw.tmp");
    {
        let mut out = BufWriter::with_capacity(IO_BUF, File::create(&tmp)?);
        view.copy_range_to(0, view.virtual_size(), &mut out)?;
        out.flush()?;
    }
    fs::rename(&tmp, path)?;
    Ok(true)
}

pub fn file_has_nonzero(path: &Path) -> Result<bool> {
    let mut reader = BufReader::with_capacity(IO_BUF, File::open(path)?);
    let mut buf = vec![0u8; IO_BUF];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Ok(true);
        }
    }
}
