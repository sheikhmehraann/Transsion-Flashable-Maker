use crate::{naming, sparse};
use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const LOGICAL_PARTITIONS: &[&str] = &[
    "system",
    "system_ext",
    "vendor",
    "product",
    "odm",
    "system_dlkm",
    "vendor_dlkm",
    "odm_dlkm",
    "tr_carrier",
    "tr_company",
    "tr_manifest",
    "tr_misc",
    "tr_overlayfs",
    "tr_preload",
    "tr_product",
    "tr_region",
];

const NON_SLOTTED_PARTITIONS: &[&str] = &[
    "boot_para",
    "cache",
    "cust",
    "efuse",
    "expdb",
    "frp",
    "metadata",
    "misc",
    "nvcfg",
    "nvdata",
    "nvram",
    "otp",
    "para",
    "persist",
    "proinfo",
    "protect1",
    "protect2",
    "sec1",
    "seccfg",
    "tranfs",
    "userdata",
    "userdata_stripe_0",
    "userdata_stripe_1",
];

const RAW_UNCOMPRESSED_PARTITIONS: &[&str] = &["boot", "vendor_boot", "lk", "vbmeta"];
const LARGE_IMAGE_THRESHOLD: u64 = 32 * 1024 * 1024;

pub struct PackConfig {
    pub stage_dir: PathBuf,
    pub output: Option<PathBuf>,
    pub device: String,
    pub codename: String,
    pub version: String,
    pub maintainer: String,
    pub zst_level: i32,
    pub zip_level: u8,
    pub vbmeta: String,
    pub assets_dir: PathBuf,
}

fn is_logical(name: &str) -> bool {
    LOGICAL_PARTITIONS.contains(&name) || name.starts_with("tr_")
}

fn is_non_slotted(name: &str) -> bool {
    NON_SLOTTED_PARTITIONS.contains(&name)
}

fn keeps_raw_img(name: &str) -> bool {
    RAW_UNCOMPRESSED_PARTITIONS.contains(&name)
}

fn format_utc_mmddyyyy(unix_secs: i64) -> String {
    let z = unix_secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{:02}/{:02}/{:04}", m, d, year)
}

fn center_line(text: &str, width: usize) -> String {
    let len = text.chars().count();
    if len >= width {
        return text.to_string();
    }
    let pad = (width - len) / 2;
    format!("{}{}", " ".repeat(pad), text)
}

fn collect_images(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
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
        if p.metadata()?.len() == 0 {
            continue;
        }
        map.entry(base).or_insert(p);
    }
    Ok(map)
}

fn compress_zst(src: &Path, dst: &Path, level: i32, workers: u32) -> Result<u64> {
    let src_len = src.metadata()?.len();
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, File::open(src)?);
    let out = BufWriter::with_capacity(4 * 1024 * 1024, File::create(dst)?);
    let mut enc = zstd::stream::write::Encoder::new(out, level)?;
    let _ = enc.set_pledged_src_size(Some(src_len));
    if workers > 1 {
        let _ = enc.multithread(workers);
    }
    let _ = enc.long_distance_matching(true);
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        enc.write_all(&buf[..n])?;
    }
    let mut inner = enc.finish()?;
    inner.flush()?;
    Ok(dst.metadata()?.len())
}

fn write_zip_file(
    zip: &mut ZipWriter<BufWriter<File>>,
    archive_name: &str,
    src_path: &Path,
    method: CompressionMethod,
    level: Option<i64>,
    unix_mode: u32,
) -> Result<()> {
    let mut opts = SimpleFileOptions::default()
        .compression_method(method)
        .unix_permissions(unix_mode)
        .large_file(src_path.metadata()?.len() >= 0xffff_ff00);
    if method == CompressionMethod::Deflated
        && let Some(lvl) = level
    {
        opts = opts.compression_level(Some(lvl));
    }
    zip.start_file(archive_name, opts)?;
    let mut reader = BufReader::with_capacity(4 * 1024 * 1024, File::open(src_path)?);
    io::copy(&mut reader, zip)?;
    Ok(())
}

fn write_zip_bytes(
    zip: &mut ZipWriter<BufWriter<File>>,
    archive_name: &str,
    data: &[u8],
    method: CompressionMethod,
    level: Option<i64>,
    unix_mode: u32,
) -> Result<()> {
    let mut opts = SimpleFileOptions::default()
        .compression_method(method)
        .unix_permissions(unix_mode);
    if method == CompressionMethod::Deflated
        && let Some(lvl) = level
    {
        opts = opts.compression_level(Some(lvl));
    }
    zip.start_file(archive_name, opts)?;
    zip.write_all(data)?;
    Ok(())
}

fn resolve_output_path(cfg: &PackConfig) -> PathBuf {
    let default_name = naming::format_flashable_filename(&cfg.codename, &cfg.version);
    match &cfg.output {
        Some(p)
            if p.is_dir()
                || p.to_string_lossy().ends_with(['/', '\\'])
                || !p.extension().is_some_and(|e| e.eq_ignore_ascii_case("zip")) =>
        {
            p.join(default_name)
        }
        Some(p) => p.clone(),
        None => PathBuf::from(default_name),
    }
}

pub fn build_flashable(cfg: &PackConfig) -> Result<PathBuf> {
    let t_start = Instant::now();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4);

    let images = collect_images(&cfg.stage_dir)?;
    if images.is_empty() {
        bail!("no partition images found in {}", cfg.stage_dir.display());
    }

    let paths: Vec<PathBuf> = images.values().cloned().collect();
    paths.par_iter().try_for_each(|p| -> Result<()> {
        let _ = sparse::unsparse_in_place(p)?;
        Ok(())
    })?;

    let mut logical_list: Vec<(String, u64)> = Vec::new();
    for (name, path) in &images {
        if is_logical(name) {
            logical_list.push((name.clone(), path.metadata()?.len()));
        }
    }

    let tmp_dir = tempfile::tempdir_in(&cfg.stage_dir)
        .or_else(|_| tempfile::tempdir())
        .context("failed to create compression staging dir")?;

    let mut packed: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();
    if cfg.zst_level > 0 {
        let mut small = Vec::new();
        let mut large = Vec::new();
        for (name, path) in &images {
            if keeps_raw_img(name) {
                packed.insert(name.clone(), (format!("{}.img", name), path.clone()));
                continue;
            }
            let sz = path.metadata()?.len();
            if sz >= LARGE_IMAGE_THRESHOLD {
                large.push((name.clone(), path.clone(), sz));
            } else {
                small.push((name.clone(), path.clone(), sz));
            }
        }
        large.sort_by_key(|x| std::cmp::Reverse(x.2));

        let small_out: Vec<(String, String, PathBuf)> = small
            .par_iter()
            .map(|(name, path, _)| -> Result<(String, String, PathBuf)> {
                let aname = format!("{}.img.zst", name);
                let dst = tmp_dir.path().join(&aname);
                compress_zst(path, &dst, cfg.zst_level, 1)?;
                Ok((name.clone(), aname, dst))
            })
            .collect::<Result<Vec<_>>>()?;
        for (name, aname, dst) in small_out {
            packed.insert(name, (aname, dst));
        }

        for (name, path, sz) in large {
            let aname = format!("{}.img.zst", name);
            let dst = tmp_dir.path().join(&aname);
            println!(
                "[pack] Compressing {}.img ({:.1} MiB) with zstd -{} -T{}...",
                name,
                sz as f64 / (1024.0 * 1024.0),
                cfg.zst_level,
                threads
            );
            compress_zst(&path, &dst, cfg.zst_level, threads)?;
            packed.insert(name, (aname, dst));
        }
    } else {
        for (name, path) in &images {
            packed.insert(name.clone(), (format!("{}.img", name), path.clone()));
        }
    }

    let mut op_list = String::new();
    if !logical_list.is_empty() {
        let total_logical: u64 = logical_list.iter().map(|(_, sz)| *sz).sum();
        op_list.push_str("remove_all_groups\n");
        op_list.push_str(&format!("add_group main {}\n", total_logical));
        for (name, sz) in &logical_list {
            op_list.push_str(&format!("add {}${{SLOT}} main\n", name));
            op_list.push_str(&format!("resize {}${{SLOT}} {}\n", name, sz));
        }
    }

    let maintainer = if cfg.maintainer.trim().is_empty() {
        "Mehraan"
    } else {
        cfg.maintainer.trim()
    };
    let build_date = format_utc_mmddyyyy(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    );
    let avb_label = match cfg.vbmeta.to_ascii_lowercase().as_str() {
        "disable" => "Disabled",
        "enable" => "Enabled",
        _ => "Skipped",
    };
    let codename_clean = cfg.codename.trim();
    let device_line = if codename_clean.is_empty() {
        cfg.device.clone()
    } else {
        format!("{} ({})", cfg.device, codename_clean)
    };

    let mut script = String::new();
    script.push_str("ui_print \"========================================\"\n");
    script.push_str(&format!(
        "ui_print \"{}\"\n",
        center_line("Flashing Script By Mehraan", 40)
    ));
    script.push_str("ui_print \"========================================\"\n");
    script.push_str(&format!("ui_print \" Device     : {}\"\n", device_line));
    script.push_str(&format!("ui_print \" Version    : {}\"\n", cfg.version));
    script.push_str(&format!("ui_print \" Maintainer : {}\"\n", maintainer));
    script.push_str(&format!("ui_print \" Build Date : {}\"\n", build_date));
    script.push_str("ui_print \"========================================\"\n");
    script.push_str("show_progress \"0.1\" \"2\"\n");
    if !codename_clean.is_empty() {
        script.push_str(&format!("verify_device \"{}\"\n", codename_clean));
        script.push_str(&format!("ui_print \"Verified Device : {}\"\n", codename_clean));
    }
    script.push_str("ui_print \"Active Slot : ${SLOT_NAME}\"\n");
    script.push_str(&format!("ui_print \"AVB vbmeta : {}\"\n", avb_label));
    script.push_str("ui_print \"========================================\"\n");
    script.push_str(&format!(
        "ui_print \"{}\"\n",
        center_line("Flashing Images on The Device", 40)
    ));
    script.push_str("ui_print \"========================================\"\n");

    if !logical_list.is_empty() {
        script.push_str("update_dynamic_partitions \"dynamic_partitions_op_list\"\n");
    }

    let total_steps = images.len().max(1) as f32;
    for (idx, name) in images.keys().enumerate() {
        let (entry_name, _) = &packed[name];
        let mode = if entry_name.ends_with(".zst") {
            "0"
        } else {
            "3"
        };
        if is_logical(name) {
            script.push_str(&format!("ui_print \"Flashing {}...\"\n", name));
            script.push_str(&format!(
                "package_flash_partition \"{}\" \"{}\" \"/dev/block/mapper/{}${{SLOT}}\"\n",
                mode, entry_name, name
            ));
        } else if is_non_slotted(name) {
            script.push_str(&format!("ui_print \"Flashing {}...\"\n", name));
            script.push_str(&format!(
                "package_flash_partition \"{}\" \"{}\" \"/dev/block/by-name/{}\"\n",
                mode, entry_name, name
            ));
        } else {
            script.push_str(&format!("ui_print \"Flashing {} to both slots...\"\n", name));
            script.push_str(&format!(
                "package_flash_partition \"{}\" \"{}\" \"/dev/block/by-name/{}_a\"\n",
                mode, entry_name, name
            ));
            script.push_str(&format!(
                "package_flash_partition \"{}\" \"{}\" \"/dev/block/by-name/{}_b\"\n",
                mode, entry_name, name
            ));
        }
        script.push_str(&format!(
            "set_progress \"{:.2}\"\n",
            0.1 + 0.85 * ((idx + 1) as f32 / total_steps)
        ));
    }

    if !logical_list.is_empty() {
        script.push_str("remap_dynamic_partitions \"dynamic_partitions_op_list\"\n");
    }

    match cfg.vbmeta.to_ascii_lowercase().as_str() {
        "disable" => script.push_str("avb_disable\n"),
        "enable" => script.push_str("avb_enable\n"),
        _ => {}
    }

    script.push_str("sync\n");
    script.push_str("set_progress \"1.00\"\n");
    script.push_str("ui_print \"\"\n");
    script.push_str("ui_print \"========================================\"\n");
    script.push_str(&format!(
        "ui_print \"{}\"\n",
        center_line("ROM Flashing Completed", 40)
    ));
    script.push_str("ui_print \"========================================\"\n");

    let out_path = resolve_output_path(cfg);
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let meta_method = if cfg.zip_level > 0 {
        CompressionMethod::Deflated
    } else {
        CompressionMethod::Stored
    };
    let meta_level = if cfg.zip_level > 0 {
        Some(cfg.zip_level as i64)
    } else {
        None
    };

    let t_pack = Instant::now();
    println!(
        "[pack] Writing {} (zst={}, zip={})...",
        out_path.display(),
        cfg.zst_level,
        cfg.zip_level
    );

    let out_file = BufWriter::with_capacity(4 * 1024 * 1024, File::create(&out_path)?);
    let mut zip = ZipWriter::new(out_file);

    let update_bin = cfg
        .assets_dir
        .join("META-INF/com/google/android/update-binary");
    if !update_bin.exists() {
        bail!("missing update-binary at {}", update_bin.display());
    }
    write_zip_file(
        &mut zip,
        "META-INF/com/google/android/update-binary",
        &update_bin,
        meta_method,
        meta_level,
        0o755,
    )?;
    write_zip_bytes(
        &mut zip,
        "META-INF/com/google/android/updater-script",
        script.as_bytes(),
        meta_method,
        meta_level,
        0o644,
    )?;

    let avbctl = cfg.assets_dir.join("META-INF/bin/avbctl");
    if avbctl.exists() {
        write_zip_file(
            &mut zip,
            "META-INF/bin/avbctl",
            &avbctl,
            meta_method,
            meta_level,
            0o755,
        )?;
    }
    let lptools = cfg.assets_dir.join("META-INF/bin/lptools/lptools");
    if lptools.exists() {
        write_zip_file(
            &mut zip,
            "META-INF/bin/lptools/lptools",
            &lptools,
            meta_method,
            meta_level,
            0o755,
        )?;
    }
    if !op_list.is_empty() {
        write_zip_bytes(
            &mut zip,
            "dynamic_partitions_op_list",
            op_list.as_bytes(),
            meta_method,
            meta_level,
            0o644,
        )?;
    }

    for (entry_name, src_path) in packed.values() {
        let is_zst = entry_name.ends_with(".zst");
        let (method, level) = if !is_zst && cfg.zip_level > 0 {
            (CompressionMethod::Deflated, Some(cfg.zip_level as i64))
        } else {
            (CompressionMethod::Stored, None)
        };
        write_zip_file(&mut zip, entry_name, src_path, method, level, 0o644)?;
        if is_zst {
            let _ = fs::remove_file(src_path);
        }
    }

    let mut inner = zip.finish()?;
    inner.flush()?;
    let final_sz = out_path.metadata()?.len();
    println!(
        "[pack] Built {} ({:.2} MiB) [pack: {}s, total: {}s]",
        out_path.display(),
        final_sz as f64 / (1024.0 * 1024.0),
        t_pack.elapsed().as_secs(),
        t_start.elapsed().as_secs()
    );
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tempfile::TempDir;
    use zip::ZipArchive;

    #[test]
    fn builds_alphabetical_centered_flashable_without_skips() {
        let dir = TempDir::new().unwrap();
        let assets = dir.path().join("assets");
        fs::create_dir_all(assets.join("META-INF/com/google/android")).unwrap();
        fs::write(
            assets.join("META-INF/com/google/android/update-binary"),
            b"ELF_STUB",
        )
        .unwrap();

        let stage = dir.path().join("stage");
        fs::create_dir_all(&stage).unwrap();
        fs::write(stage.join("vbmeta.img"), vec![0x11u8; 4096]).unwrap();
        fs::write(stage.join("boot.img"), vec![0x22u8; 8192]).unwrap();
        fs::write(stage.join("lk.img"), vec![0x33u8; 4096]).unwrap();
        fs::write(stage.join("vendor_boot.img"), vec![0x44u8; 4096]).unwrap();
        fs::write(stage.join("system.img"), vec![0x55u8; 8192]).unwrap();
        fs::write(stage.join("userdata.img"), vec![0x66u8; 4096]).unwrap();

        let out_dir = dir.path().join("out");
        let built = build_flashable(&PackConfig {
            stage_dir: stage,
            output: Some(out_dir),
            device: "Infinix GT 20 Pro".into(),
            codename: "X6871".into(),
            version: "16.3.0.155SP22(IN009PF001AZ)".into(),
            maintainer: "Mehraan".into(),
            zst_level: 3,
            zip_level: 0,
            vbmeta: "skip".into(),
            assets_dir: assets,
        })
        .unwrap();
        assert_eq!(
            built.file_name().unwrap().to_str().unwrap(),
            "X6871-16.3.0.155SP22(IN009PF001AZ)-Flashable.zip"
        );

        let mut z = ZipArchive::new(File::open(&built).unwrap()).unwrap();
        let names: Vec<String> = (0..z.len())
            .map(|i| z.by_index(i).unwrap().name().to_string())
            .collect();
        assert!(names.contains(&"boot.img".to_string()));
        assert!(names.contains(&"lk.img".to_string()));
        assert!(names.contains(&"vbmeta.img".to_string()));
        assert!(names.contains(&"vendor_boot.img".to_string()));
        assert!(names.contains(&"system.img.zst".to_string()));
        assert!(names.contains(&"userdata.img.zst".to_string()));

        let mut script = String::new();
        z.by_name("META-INF/com/google/android/updater-script")
            .unwrap()
            .read_to_string(&mut script)
            .unwrap();
        assert!(script.contains("Flashing Script By Mehraan"));
        assert!(script.contains("Flashing Images on The Device"));
        assert!(script.contains("ROM Flashing Completed"));
        assert!(script.contains("Active Slot : ${SLOT_NAME}"));
        let p_boot = script.find("Flashing boot to both slots...").unwrap();
        let p_lk = script.find("Flashing lk to both slots...").unwrap();
        let p_sys = script.find("Flashing system...").unwrap();
        let p_user = script.find("Flashing userdata...").unwrap();
        let p_vb = script.find("Flashing vbmeta to both slots...").unwrap();
        let p_vboot = script.find("Flashing vendor_boot to both slots...").unwrap();
        assert!(p_boot < p_lk && p_lk < p_sys && p_sys < p_user && p_user < p_vb && p_vb < p_vboot);
    }
}
