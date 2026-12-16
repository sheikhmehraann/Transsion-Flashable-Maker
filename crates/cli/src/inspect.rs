use crate::{lp, merge, sparse::SparseView};
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

fn detect_magic(head: &[u8]) -> &'static str {
    if head.len() >= 1028 && &head[1024..1028] == b"\xe2\xe1\xf5\xe0" {
        return "EROFS";
    }
    if head.len() >= 1082 && &head[1080..1082] == b"\x53\xef" {
        return "EXT4";
    }
    if head.len() >= 1028 && &head[1024..1028] == b"\x10\x20\xf5\xf2" {
        return "F2FS";
    }
    if head.len() >= 8 && &head[0..8] == b"ANDROID!" {
        return "ANDROID_BOOT";
    }
    if head.len() >= 8 && &head[0..8] == b"VNDRBOOT" {
        return "VENDOR_BOOT";
    }
    if head.len() >= 4 && &head[0..4] == b"AVB0" {
        return "AVB_VBMETA";
    }
    if head.len() >= 4 && &head[0..4] == b"\xd7\xb7\xab\x1e" {
        return "DTBO";
    }
    if head.len() >= 4 && &head[0..4] == b"\x3a\xff\x26\xed" {
        return "ANDROID_SPARSE";
    }
    if head.len() >= 4 && &head[0..4] == b"\x88\x16\x88\x58" {
        return "MTK_IMG_HDR";
    }
    if head.len() >= 8 && &head[0..8] == b"MMM\x01\x38\x00\x00\x00" {
        return "MTK_PRELOADER";
    }
    "RAW"
}

fn sha12_file(path: &Path) -> Result<String> {
    let mut reader = BufReader::with_capacity(512 * 1024, File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 512 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let d = hasher.finalize();
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d[0], d[1], d[2], d[3], d[4], d[5]
    ))
}

fn format_mib(bytes: u64) -> String {
    format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
}

pub fn inspect_rom_tree(root: &Path, report_out: Option<&Path>) -> Result<String> {
    let layout = merge::discover_rom_layout(root)?;
    let mut md = String::new();
    md.push_str("# Transsion ROM Inspection Report\n\n");
    md.push_str(&format!("- Base directory: `{}`\n", layout.base_dir.display()));
    md.push_str(&format!(
        "- Region directories ({}): {}\n\n",
        layout.region_dirs.len(),
        if layout.region_dirs.is_empty() {
            "none".to_string()
        } else {
            layout
                .region_dirs
                .iter()
                .map(|p| format!("`{}`", p.file_name().unwrap_or_default().to_string_lossy()))
                .collect::<Vec<_>>()
                .join(", ")
        }
    ));

    md.push_str("## Static Images\n\n");
    md.push_str("| Scope | File | Size | Format | SHA12 |\n");
    md.push_str("| :--- | :--- | ---: | :--- | :--- |\n");

    let mut scopes: Vec<(String, &Path)> = vec![("BASE".to_string(), layout.base_dir.as_path())];
    for r in &layout.region_dirs {
        let label = format!("REGION:{}", r.file_name().unwrap_or_default().to_string_lossy());
        scopes.push((label, r.as_path()));
    }

    for (scope, dir) in scopes {
        let mut entries: Vec<_> = fs::read_dir(dir)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| {
                            let l = n.to_ascii_lowercase();
                            (l.ends_with(".img") || l == "logo.bin") && l != "super.img"
                        })
            })
            .collect();
        entries.sort();

        for p in entries {
            let sz = p.metadata()?.len();
            let mut f = File::open(&p)?;
            let mut head = vec![0u8; sz.min(2048) as usize];
            let _ = f.read_exact(&mut head);
            let fmt = detect_magic(&head);
            let sha = sha12_file(&p)?;
            md.push_str(&format!(
                "| `{}` | `{}` | {} | `{}` | `{}` |\n",
                scope,
                p.file_name().unwrap_or_default().to_string_lossy(),
                format_mib(sz),
                fmt,
                sha
            ));
        }
    }

    let base_super = layout.base_dir.join("super.img");
    if base_super.exists() {
        let base_view = SparseView::open(&base_super)?;
        let base_parts = lp::read_super_partitions(&base_view)?;
        let mut base_map: BTreeMap<String, (u64, &'static str, bool)> = BTreeMap::new();

        md.push_str(&format!(
            "\n## Base super.img (sparse={}, virtual={})\n\n",
            base_view.is_sparse(),
            format_mib(base_view.virtual_size())
        ));
        md.push_str("| Partition | Size | Format | Non-Zero | Verdict |\n");
        md.push_str("| :--- | ---: | :--- | :---: | :--- |\n");

        for p in &base_parts {
            let nz = lp::partition_has_nonzero(&base_view, p)?;
            let mut head = vec![0u8; p.size_bytes.min(2048) as usize];
            if let Some(first) = p.extents.first()
                && first.target_type == 0
            {
                let _ = base_view.read_at(first.target_data * 512, &mut head);
            }
            let fmt = if nz { detect_magic(&head) } else { "ALL_ZERO_STUB" };
            let verdict = if nz { "REAL" } else { "ZERO_STUB" };
            md.push_str(&format!(
                "| `{}` | {} | `{}` | {} | {} |\n",
                p.base_name,
                format_mib(p.size_bytes),
                fmt,
                if nz { "yes" } else { "no" },
                verdict
            ));
            base_map.insert(p.base_name.clone(), (p.size_bytes, fmt, nz));
        }

        for r in &layout.region_dirs {
            let reg_super = r.join("super.img");
            if !reg_super.exists() {
                continue;
            }
            let rname = r.file_name().unwrap_or_default().to_string_lossy();
            let reg_view = SparseView::open(&reg_super)?;
            let reg_parts = lp::read_super_partitions(&reg_view)?;

            md.push_str(&format!("\n## Region `{}` super.img\n\n", rname));
            md.push_str("| Partition | Size | Format | Action |\n");
            md.push_str("| :--- | ---: | :--- | :--- |\n");

            for p in &reg_parts {
                let nz = lp::partition_has_nonzero(&reg_view, p)?;
                let mut head = vec![0u8; p.size_bytes.min(2048) as usize];
                if let Some(first) = p.extents.first()
                    && first.target_type == 0
                {
                    let _ = reg_view.read_at(first.target_data * 512, &mut head);
                }
                let fmt = if nz { detect_magic(&head) } else { "ALL_ZERO_STUB" };
                let action = if nz {
                    "OVERRIDE_BASE"
                } else if base_map.contains_key(&p.base_name) {
                    "SKIP_STUB_KEEP_BASE"
                } else {
                    "SKIP_STUB"
                };
                md.push_str(&format!(
                    "| `{}` | {} | `{}` | {} |\n",
                    p.base_name,
                    format_mib(p.size_bytes),
                    fmt,
                    action
                ));
            }
        }
    }

    if let Some(out) = report_out {
        if let Some(parent) = out.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out, &md)?;
    }

    Ok(md)
}
