use crate::{lp, sparse};
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SKIP_STATIC: &[&str] = &[
    "cache",
    "efuse",
    "metadata",
    "preloader",
    "preloader_emmc",
    "preloader_ufs",
    "super",
    "super_empty",
    "tranfs",
    "userdata",
    "userdata_stripe_0",
    "userdata_stripe_1",
    "vendor_boot-debug",
];

pub struct RomLayout {
    pub base_dir: PathBuf,
    pub region_dirs: Vec<PathBuf>,
}

pub fn discover_rom_layout(root: &Path) -> Result<RomLayout> {
    let mut supers = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let p = entry?.path();
            if p.is_dir() {
                stack.push(p);
            } else if p
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("super.img"))
            {
                supers.push(p);
            }
        }
    }

    if supers.is_empty() {
        return Ok(RomLayout {
            base_dir: root.to_path_buf(),
            region_dirs: Vec::new(),
        });
    }

    supers.sort_by_key(|p| p.components().count());
    let base_dir = supers[0]
        .parent()
        .unwrap_or(root)
        .to_path_buf();

    let mut region_dirs = Vec::new();
    for s in supers.iter().skip(1) {
        if let Some(parent) = s.parent()
            && parent != base_dir
        {
            region_dirs.push(parent.to_path_buf());
        }
    }
    region_dirs.sort();
    region_dirs.dedup();

    Ok(RomLayout {
        base_dir,
        region_dirs,
    })
}

fn select_region_dir(regions: &[PathBuf], requested: &str) -> Option<PathBuf> {
    if regions.is_empty() {
        return None;
    }
    let req = requested.trim();
    if req.is_empty() {
        if regions.len() == 1 {
            return Some(regions[0].clone());
        }
        return None;
    }

    let aliases: Vec<&str> = match req.to_ascii_uppercase().as_str() {
        "IN" => vec!["IN", "INDIA"],
        "ID" => vec!["ID", "INDONESIA"],
        "RU" => vec!["RU", "RUSSIA"],
        "TR" => vec!["TR", "TURKEY"],
        "PK" => vec!["PK", "PAKISTAN"],
        "BD" => vec!["BD", "BANGLADESH"],
        "PH" => vec!["PH", "PHILIPPINES"],
        "TH" => vec!["TH", "THAILAND"],
        "VN" => vec!["VN", "VIETNAM"],
        "MY" => vec!["MY", "MALAYSIA"],
        "EU" | "EEA" => vec!["EU", "EEA", "EUROPE"],
        "GL" | "GLOBAL" => vec!["GL", "GLOBAL", "OP"],
        _ => vec![req],
    };

    for dir in regions {
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if aliases.iter().any(|a| name.eq_ignore_ascii_case(a)) {
            return Some(dir.clone());
        }
    }
    if regions.len() == 1 {
        return Some(regions[0].clone());
    }
    None
}

fn is_skipped_static(name: &str) -> bool {
    SKIP_STATIC.contains(&name)
        || name.starts_with("userdata")
        || name.ends_with("-debug")
        || name.starts_with("super")
        || name.starts_with("mcf_ota_")
}

fn collect_static_in_dir(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let mut map = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if !p.is_file() {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = fname.to_ascii_lowercase();
        let part = if let Some(stem) = lower.strip_suffix(".img") {
            stem.to_string()
        } else if lower == "logo.bin" {
            "logo".to_string()
        } else {
            continue;
        };
        let base = part
            .strip_suffix("_a")
            .or_else(|| part.strip_suffix("_b"))
            .unwrap_or(&part)
            .to_string();
        if is_skipped_static(&base) || p.metadata()?.len() == 0 {
            continue;
        }
        map.entry(base).or_insert(p);
    }
    Ok(map)
}

pub fn merge_stock_rom(
    extracted_root: &Path,
    stage_dir: &Path,
    region: &str,
    cleanup_source: bool,
) -> Result<usize> {
    fs::create_dir_all(stage_dir)?;
    let layout = discover_rom_layout(extracted_root)?;
    let chosen_region = select_region_dir(&layout.region_dirs, region);

    println!("[merge] Base ROM dir: {}", layout.base_dir.display());
    if let Some(r) = &chosen_region {
        println!("[merge] Region override dir: {}", r.display());
    }

    let base_super = layout.base_dir.join("super.img");
    if base_super.exists() {
        println!("[merge] Unpacking base super.img in parallel...");
        let base_parts = lp::unpack_super(&base_super, stage_dir, true)?;
        println!("[merge] Extracted {} real logical partition(s) from base super.img", base_parts.len());
        if cleanup_source {
            let _ = fs::remove_file(&base_super);
        }
    }

    if let Some(reg_dir) = &chosen_region {
        let reg_super = reg_dir.join("super.img");
        if reg_super.exists() {
            println!("[merge] Unpacking real regional overrides from {}...", reg_super.display());
            let reg_parts = lp::unpack_super(&reg_super, stage_dir, true)?;
            println!(
                "[merge] Applied {} real regional logical override(s): {}",
                reg_parts.len(),
                reg_parts
                    .iter()
                    .map(|(n, _, _)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            if cleanup_source {
                let _ = fs::remove_file(&reg_super);
            }
        }
    }

    let base_statics = collect_static_in_dir(&layout.base_dir)?;
    for (name, src) in &base_statics {
        let dst = stage_dir.join(format!("{}.img", name));
        if dst.exists() {
            continue;
        }
        if cleanup_source {
            if fs::rename(src, &dst).is_err() {
                fs::copy(src, &dst)?;
                let _ = fs::remove_file(src);
            }
        } else {
            fs::copy(src, &dst)?;
        }
    }

    if let Some(reg_dir) = &chosen_region {
        let reg_statics = collect_static_in_dir(reg_dir)?;
        for (name, src) in &reg_statics {
            if sparse::file_has_nonzero(src)? {
                let dst = stage_dir.join(format!("{}.img", name));
                if cleanup_source {
                    if fs::rename(src, &dst).is_err() {
                        fs::copy(src, &dst)?;
                        let _ = fs::remove_file(src);
                    }
                } else {
                    fs::copy(src, &dst)?;
                }
                println!("[merge] Applied regional static override: {}.img", name);
            }
        }
    }

    let count = fs::read_dir(stage_dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("img"))
        .count();
    if count == 0 {
        bail!("merge produced zero partition images in {}", stage_dir.display());
    }
    println!("[merge] Staged {} total partition image(s)", count);
    Ok(count)
}
