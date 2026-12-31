use anyhow::{Context, Result, bail};
use brotli_decompressor::Decompressor as BrotliDecoder;
use bzip2::read::BzDecoder;
use std::io::{Cursor, Read};

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamCompression {
    None,
    Bz2,
    Brotli,
}

impl StreamCompression {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::None),
            1 => Ok(Self::Bz2),
            2 => Ok(Self::Brotli),
            other => bail!("unsupported bsdiff stream compression id {}", other),
        }
    }
}

pub fn decode_offtin(buf: &[u8]) -> i64 {
    let mut y = (buf[7] & 0x7f) as i64;
    for &b in buf[..7].iter().rev() {
        y = y * 256 + b as i64;
    }
    if (buf[7] & 0x80) != 0 { -y } else { y }
}

fn decompress_stream(raw: &[u8], kind: StreamCompression) -> Result<Vec<u8>> {
    match kind {
        StreamCompression::None => Ok(raw.to_vec()),
        StreamCompression::Bz2 => {
            let mut out = Vec::new();
            BzDecoder::new(Cursor::new(raw))
                .read_to_end(&mut out)
                .context("bzip2 stream decode failed in bspatch")?;
            Ok(out)
        }
        StreamCompression::Brotli => {
            let mut out = Vec::new();
            BrotliDecoder::new(Cursor::new(raw), 65_536)
                .read_to_end(&mut out)
                .context("brotli stream decode failed in bspatch")?;
            Ok(out)
        }
    }
}

pub fn apply_patch(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    if patch.len() < 32 {
        bail!("truncated bspatch header ({} bytes)", patch.len());
    }

    let (ctrl_comp, diff_comp, extra_comp, ctrl_len, diff_len, new_size) =
        if &patch[0..8] == b"BSDIFF40" {
            (
                StreamCompression::Bz2,
                StreamCompression::Bz2,
                StreamCompression::Bz2,
                decode_offtin(&patch[8..16]),
                decode_offtin(&patch[16..24]),
                decode_offtin(&patch[24..32]),
            )
        } else if &patch[0..5] == b"BSDF2" {
            (
                StreamCompression::from_byte(patch[5])?,
                StreamCompression::from_byte(patch[6])?,
                StreamCompression::from_byte(patch[7])?,
                decode_offtin(&patch[8..16]),
                decode_offtin(&patch[16..24]),
                decode_offtin(&patch[24..32]),
            )
        } else {
            bail!("unrecognized bspatch magic header");
        };

    if ctrl_len < 0 || diff_len < 0 || new_size < 0 {
        bail!(
            "negative bspatch header lengths: ctrl={}, diff={}, new={}",
            ctrl_len,
            diff_len,
            new_size
        );
    }

    let ctrl_len = ctrl_len as usize;
    let diff_len = diff_len as usize;
    let new_size = new_size as usize;

    let ctrl_end = 32usize
        .checked_add(ctrl_len)
        .filter(|&e| e <= patch.len())
        .context("corrupt bspatch ctrl_len exceeds patch buffer")?;
    let diff_end = ctrl_end
        .checked_add(diff_len)
        .filter(|&e| e <= patch.len())
        .context("corrupt bspatch diff_len exceeds patch buffer")?;

    let ctrl_raw = decompress_stream(&patch[32..ctrl_end], ctrl_comp)?;
    let diff_raw = decompress_stream(&patch[ctrl_end..diff_end], diff_comp)?;
    let extra_raw = decompress_stream(&patch[diff_end..], extra_comp)?;

    if ctrl_raw.len() % 24 != 0 {
        bail!("corrupt bspatch control stream length {}", ctrl_raw.len());
    }

    let mut new_buf = vec![0u8; new_size];
    let mut old_pos: i64 = 0;
    let mut new_pos: usize = 0;
    let mut diff_pos: usize = 0;
    let mut extra_pos: usize = 0;
    let old_len_i64 = old.len() as i64;

    let (ctrl_tuples, _) = ctrl_raw.as_chunks::<24>();
    for tuple in ctrl_tuples {
        let add_len = decode_offtin(&tuple[0..8]);
        let copy_len = decode_offtin(&tuple[8..16]);
        let seek_off = decode_offtin(&tuple[16..24]);

        if add_len < 0 || copy_len < 0 {
            bail!("negative control tuple length in bspatch");
        }
        let add_len = add_len as usize;
        let copy_len = copy_len as usize;

        if new_pos.checked_add(add_len).is_none_or(|e| e > new_size) {
            bail!("bspatch add exceeds target new_size");
        }
        if diff_pos.checked_add(add_len).is_none_or(|e| e > diff_raw.len()) {
            bail!("bspatch diff stream underflow");
        }

        let diff_slice = &diff_raw[diff_pos..diff_pos + add_len];
        let dst_slice = &mut new_buf[new_pos..new_pos + add_len];

        if old_pos >= 0 && old_pos + add_len as i64 <= old_len_i64 {
            let src_slice = &old[old_pos as usize..old_pos as usize + add_len];
            for ((dst, &d), &s) in dst_slice.iter_mut().zip(diff_slice).zip(src_slice) {
                *dst = d.wrapping_add(s);
            }
        } else {
            for (i, &d) in diff_slice.iter().enumerate() {
                let op = old_pos + i as i64;
                let ov = if op >= 0 && op < old_len_i64 {
                    old[op as usize]
                } else {
                    0
                };
                dst_slice[i] = d.wrapping_add(ov);
            }
        }

        new_pos += add_len;
        diff_pos += add_len;
        old_pos += add_len as i64;

        if new_pos.checked_add(copy_len).is_none_or(|e| e > new_size) {
            bail!("bspatch extra copy exceeds target new_size");
        }
        if extra_pos
            .checked_add(copy_len)
            .is_none_or(|e| e > extra_raw.len())
        {
            bail!("bspatch extra stream underflow");
        }

        new_buf[new_pos..new_pos + copy_len]
            .copy_from_slice(&extra_raw[extra_pos..extra_pos + copy_len]);
        new_pos += copy_len;
        extra_pos += copy_len;
        old_pos += seek_off;
    }

    if new_pos != new_size {
        bail!(
            "bspatch produced {} bytes, expected {}",
            new_pos,
            new_size
        );
    }

    Ok(new_buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bzip2::Compression;
    use bzip2::write::BzEncoder;
    use std::io::Write;

    fn encode_offtin(val: i64) -> [u8; 8] {
        let mut mag = val.unsigned_abs();
        let mut out = [0u8; 8];
        for slot in &mut out {
            *slot = (mag & 0xff) as u8;
            mag >>= 8;
        }
        if val < 0 {
            out[7] |= 0x80;
        }
        out
    }

    #[test]
    fn decodes_signed_offtin_roundtrip() {
        for v in [0i64, 1, -1, 4096, -4096, 123_456_789, -987_654_321] {
            assert_eq!(decode_offtin(&encode_offtin(v)), v);
        }
    }

    #[test]
    fn applies_bsdf2_and_bsdiff40_with_negative_seek() {
        let old = b"AAAABBBBCCCCDDDD".to_vec();
        let new_expected = b"AAAAXXXXCCCCYYYYBBBB".to_vec();

        let mut ctrl = Vec::new();
        ctrl.extend_from_slice(&encode_offtin(4));
        ctrl.extend_from_slice(&encode_offtin(4));
        ctrl.extend_from_slice(&encode_offtin(4));

        ctrl.extend_from_slice(&encode_offtin(4));
        ctrl.extend_from_slice(&encode_offtin(4));
        ctrl.extend_from_slice(&encode_offtin(-8));

        ctrl.extend_from_slice(&encode_offtin(4));
        ctrl.extend_from_slice(&encode_offtin(0));
        ctrl.extend_from_slice(&encode_offtin(0));

        let diff = [0u8; 12];
        let extra = b"XXXXYYYY";

        let mut bsdf2 = Vec::new();
        bsdf2.extend_from_slice(b"BSDF2");
        bsdf2.push(0);
        bsdf2.push(0);
        bsdf2.push(0);
        bsdf2.extend_from_slice(&encode_offtin(ctrl.len() as i64));
        bsdf2.extend_from_slice(&encode_offtin(diff.len() as i64));
        bsdf2.extend_from_slice(&encode_offtin(new_expected.len() as i64));
        bsdf2.extend_from_slice(&ctrl);
        bsdf2.extend_from_slice(&diff);
        bsdf2.extend_from_slice(extra);

        assert_eq!(apply_patch(&old, &bsdf2).unwrap(), new_expected);

        let bz = |data: &[u8]| -> Vec<u8> {
            let mut enc = BzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        };
        let c_bz = bz(&ctrl);
        let d_bz = bz(&diff);
        let e_bz = bz(extra);

        let mut bsdiff40 = Vec::new();
        bsdiff40.extend_from_slice(b"BSDIFF40");
        bsdiff40.extend_from_slice(&encode_offtin(c_bz.len() as i64));
        bsdiff40.extend_from_slice(&encode_offtin(d_bz.len() as i64));
        bsdiff40.extend_from_slice(&encode_offtin(new_expected.len() as i64));
        bsdiff40.extend_from_slice(&c_bz);
        bsdiff40.extend_from_slice(&d_bz);
        bsdiff40.extend_from_slice(&e_bz);

        assert_eq!(apply_patch(&old, &bsdiff40).unwrap(), new_expected);
    }
}
