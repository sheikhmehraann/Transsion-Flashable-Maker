use crate::http::{self, DownloadTarget};
use anyhow::{Context, Result, bail};
use flate2::read::DeflateDecoder;
use std::io::Read;

const TAIL_PROBE_LEN: u64 = 256 * 1024;
const U32_SENTINEL: u64 = 0xFFFF_FFFF;

#[derive(Debug, Clone)]
pub struct RemoteZipEntry {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: u64,
}

pub struct RemoteZip {
    target: DownloadTarget,
    tail_start: u64,
    tail: Vec<u8>,
    entries: Vec<RemoteZipEntry>,
}

fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    let min_i = tail.len().saturating_sub(65_557);
    let mut i = tail.len() - 22;
    loop {
        if &tail[i..i + 4] == b"PK\x05\x06" {
            let comment_len = le_u16(tail, i + 20) as usize;
            if i + 22 + comment_len == tail.len() {
                return Some(i);
            }
        }
        if i <= min_i {
            break;
        }
        i -= 1;
    }
    None
}

impl RemoteZip {
    pub fn open(target: DownloadTarget, total_size: u64) -> Result<Self> {
        let probe_len = total_size.min(TAIL_PROBE_LEN);
        let tail_start = total_size - probe_len;
        let tail = http::fetch_range_vec(&target, tail_start, probe_len as usize)
            .context("failed to read remote ZIP tail")?;

        let eocd_off = find_eocd(&tail).context("EOCD signature missing in remote ZIP")?;
        let mut cd_size = le_u32(&tail, eocd_off + 12) as u64;
        let mut cd_offset = le_u32(&tail, eocd_off + 16) as u64;

        if eocd_off >= 20 && &tail[eocd_off - 20..eocd_off - 16] == b"PK\x06\x07" {
            let e64_off = le_u64(&tail, eocd_off - 12);
            let e64 = if e64_off >= tail_start && (e64_off - tail_start) as usize + 56 <= tail.len()
            {
                let s = (e64_off - tail_start) as usize;
                tail[s..s + 56].to_vec()
            } else {
                http::fetch_range_vec(&target, e64_off, 56)?
            };
            if e64.len() < 56 || &e64[0..4] != b"PK\x06\x06" {
                bail!("invalid ZIP64 EOCD header in remote archive");
            }
            cd_size = le_u64(&e64, 40);
            cd_offset = le_u64(&e64, 48);
        }

        let cd_buf = if cd_offset >= tail_start
            && (cd_offset - tail_start).saturating_add(cd_size) <= tail.len() as u64
        {
            let s = (cd_offset - tail_start) as usize;
            tail[s..s + cd_size as usize].to_vec()
        } else {
            http::fetch_range_vec(&target, cd_offset, cd_size as usize)
                .context("failed to fetch remote ZIP central directory")?
        };

        let entries = parse_central_directory(&cd_buf)?;
        Ok(Self {
            target,
            tail_start,
            tail,
            entries,
        })
    }

    pub fn read_slice(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if offset >= self.tail_start
            && (offset - self.tail_start).saturating_add(len as u64) <= self.tail.len() as u64
        {
            let s = (offset - self.tail_start) as usize;
            return Ok(self.tail[s..s + len].to_vec());
        }
        http::fetch_range_vec(&self.target, offset, len)
    }

    pub fn find(&self, name: &str) -> Option<&RemoteZipEntry> {
        self.entries.iter().find(|e| {
            e.name.eq_ignore_ascii_case(name)
                || e.name
                    .rsplit('/')
                    .next()
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(name))
        })
    }

    pub fn data_start(&self, entry: &RemoteZipEntry) -> Result<u64> {
        let lfh = self.read_slice(entry.local_header_offset, 30)?;
        if lfh.len() < 30 || &lfh[0..4] != b"PK\x03\x04" {
            bail!("invalid local file header for {}", entry.name);
        }
        let fn_len = le_u16(&lfh, 26) as u64;
        let ex_len = le_u16(&lfh, 28) as u64;
        Ok(entry.local_header_offset + 30 + fn_len + ex_len)
    }

    pub fn read_entry_small(&self, name: &str, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let Some(entry) = self.find(name) else {
            return Ok(None);
        };
        if entry.uncompressed_size > max_bytes as u64 {
            bail!("entry {} exceeds {} bytes", name, max_bytes);
        }
        let start = self.data_start(entry)?;
        let raw = self.read_slice(start, entry.compressed_size as usize)?;
        match entry.method {
            0 => Ok(Some(raw)),
            8 => {
                let mut out = Vec::with_capacity(entry.uncompressed_size as usize);
                DeflateDecoder::new(&raw[..]).read_to_end(&mut out)?;
                Ok(Some(out))
            }
            other => bail!("unsupported ZIP compression method {} for {}", other, name),
        }
    }
}

fn parse_central_directory(cd: &[u8]) -> Result<Vec<RemoteZipEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            bail!("corrupt central directory header at {}", pos);
        }
        let method = le_u16(cd, pos + 10);
        let mut comp_size = le_u32(cd, pos + 20) as u64;
        let mut uncomp_size = le_u32(cd, pos + 24) as u64;
        let fn_len = le_u16(cd, pos + 28) as usize;
        let ex_len = le_u16(cd, pos + 30) as usize;
        let cm_len = le_u16(cd, pos + 32) as usize;
        let mut local_off = le_u32(cd, pos + 42) as u64;

        let name_start = pos + 46;
        let extra_start = name_start + fn_len;
        let next_pos = extra_start + ex_len + cm_len;
        if next_pos > cd.len() {
            bail!("truncated central directory entry");
        }

        let name = String::from_utf8_lossy(&cd[name_start..extra_start]).to_string();
        let extra = &cd[extra_start..extra_start + ex_len];
        let mut ep = 0usize;
        while ep + 4 <= extra.len() {
            let tag = le_u16(extra, ep);
            let sz = le_u16(extra, ep + 2) as usize;
            ep += 4;
            if ep + sz > extra.len() {
                break;
            }
            if tag == 0x0001 {
                let f = &extra[ep..ep + sz];
                let mut fp = 0usize;
                if uncomp_size == U32_SENTINEL && fp + 8 <= f.len() {
                    uncomp_size = le_u64(f, fp);
                    fp += 8;
                }
                if comp_size == U32_SENTINEL && fp + 8 <= f.len() {
                    comp_size = le_u64(f, fp);
                    fp += 8;
                }
                if local_off == U32_SENTINEL && fp + 8 <= f.len() {
                    local_off = le_u64(f, fp);
                }
            }
            ep += sz;
        }

        entries.push(RemoteZipEntry {
            name,
            method,
            compressed_size: comp_size,
            uncompressed_size: uncomp_size,
            local_header_offset: local_off,
        });
        pos = next_pos;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader as StdBufReader, Cursor, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    #[test]
    fn inspects_remote_stored_and_deflated_entries() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            zw.start_file(
                "META-INF/com/android/metadata",
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
            zw.write_all(b"post-build=test/dev/1\n").unwrap();

            zw.start_file(
                "payload.bin",
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
            )
            .unwrap();
            zw.write_all(b"CrAUFAKEPAYLOAD").unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = Arc::new(buf.into_inner());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let z_srv = Arc::clone(&zip_bytes);

        let srv = thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let d = Arc::clone(&z_srv);
                        thread::spawn(move || {
                            let mut reader = StdBufReader::new(stream.try_clone().unwrap());
                            let mut first = String::new();
                            if reader.read_line(&mut first).is_err() {
                                return;
                            }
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
                            if let Some(rh) =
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
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let target = DownloadTarget::direct(format!("http://{}/ota.zip", addr));
        let rz = RemoteZip::open(target, zip_bytes.len() as u64).unwrap();
        let meta = rz
            .read_entry_small("META-INF/com/android/metadata", 64 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(meta, b"post-build=test/dev/1\n");

        let p = rz.find("payload.bin").unwrap();
        assert_eq!(p.method, 0);
        let p_off = rz.data_start(p).unwrap();
        assert_eq!(&zip_bytes[p_off as usize..p_off as usize + 15], b"CrAUFAKEPAYLOAD");

        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
    }
}
