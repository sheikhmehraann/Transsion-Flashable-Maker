mod bsdiff;
mod download;
mod extract;
mod gofile_api;
mod hosts;
mod http;
mod lp;
mod merge;
mod naming;
mod pack;
mod patch;
mod payload;
mod remote_zip;
mod sparse;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum RomType {
    Auto,
    Ota,
    Incremental,
    Transsion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum OutputMode {
    Flashable,
    SystemGofile,
}

#[derive(Parser)]
#[command(
    name = "transsion-maker",
    version,
    about = "Transsion OTA / Incremental OTA / Stock Firmware anti-crack patcher and flashable builder"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Download {
        url: String,
        output: PathBuf,
        #[arg(long, default_value_t = 48)]
        connections: usize,
    },
    Extract {
        archive: PathBuf,
        out_dir: PathBuf,
    },
    UnpackSuper {
        super_img: PathBuf,
        out_dir: PathBuf,
        #[arg(long, default_value_t = true)]
        skip_zero_stubs: bool,
    },
    Merge {
        extracted_dir: PathBuf,
        stage_dir: PathBuf,
        #[arg(long, default_value = "")]
        region: String,
        #[arg(long, default_value_t = false)]
        cleanup_source: bool,
    },
    PatchSystem {
        system_img: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Build {
        #[arg(long)]
        stage_dir: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "Unknown")]
        device: String,
        #[arg(long, default_value = "device")]
        codename: String,
        #[arg(long, default_value = "1.0")]
        version: String,
        #[arg(long, default_value = "Mehraan")]
        maintainer: String,
        #[arg(long, default_value_t = 3)]
        zst_level: i32,
        #[arg(long, default_value_t = 0)]
        zip_level: u8,
        #[arg(long, default_value = "skip")]
        vbmeta: String,
        #[arg(long)]
        assets_dir: Option<PathBuf>,
    },
    Upload {
        file: PathBuf,
        #[arg(long, env = "GOFILE_TOKEN")]
        token: Option<String>,
        #[arg(long, env = "GOFILE_FOLDER_ID")]
        folder_id: Option<String>,
        #[arg(long, env = "GOFILE_ZONE", default_value = "auto")]
        zone: String,
    },
    ProbeGofile {
        #[arg(default_value = "auto")]
        zone: String,
        #[arg(default_value_t = 4)]
        top: usize,
    },
    Pipeline {
        #[arg(long)]
        url: String,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long, value_enum, default_value_t = RomType::Auto)]
        rom_type: RomType,
        #[arg(long, value_enum, default_value_t = OutputMode::Flashable)]
        output_mode: OutputMode,
        #[arg(long)]
        work_dir: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long, default_value = "Infinix GT 20 Pro")]
        device: String,
        #[arg(long, default_value = "X6871")]
        codename: String,
        #[arg(long, default_value = "1.0")]
        version: String,
        #[arg(long, default_value = "")]
        region: String,
        #[arg(long, default_value = "Mehraan")]
        maintainer: String,
        #[arg(long, default_value_t = 3)]
        zst_level: i32,
        #[arg(long, default_value_t = 0)]
        zip_level: u8,
        #[arg(long, default_value = "skip")]
        vbmeta: String,
        #[arg(long, default_value_t = 48)]
        connections: usize,
        #[arg(long)]
        assets_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        skip_patch: bool,
        #[arg(long, default_value_t = true)]
        upload: bool,
        #[arg(long, env = "GOFILE_TOKEN")]
        token: Option<String>,
        #[arg(long, env = "GOFILE_FOLDER_ID")]
        folder_id: Option<String>,
        #[arg(long, env = "GOFILE_ZONE", default_value = "auto")]
        zone: String,
    },
}

fn default_assets_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(bin_dir) = exe.parent()
    {
        for base in [bin_dir, bin_dir.parent().unwrap_or(bin_dir)] {
            let cand = base.join("assets");
            if cand.exists() {
                return cand;
            }
        }
    }
    PathBuf::from("assets")
}

fn write_gh_output(key: &str, value: &str) {
    if let Ok(gh_out) = std::env::var("GITHUB_OUTPUT")
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(gh_out)
    {
        let _ = writeln!(f, "{}={}", key, value);
    }
}

fn sanitize_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn stage_ota_partitions(
    ota: &payload::OpenedOta,
    staged: &PathBuf,
    base_url: Option<&str>,
    work_dir: &PathBuf,
    connections: usize,
    system_only: bool,
) -> Result<()> {
    let selected: Vec<String> = if system_only {
        vec!["system".to_string()]
    } else {
        ota.manifest
            .partitions
            .iter()
            .filter(|p| !p.operations.is_empty())
            .map(|p| p.name.clone())
            .collect()
    };
    if selected.is_empty() {
        bail!("OTA payload contains no partition updates");
    }
    payload::extract_ota_waves(
        ota,
        &selected,
        staged,
        base_url,
        None,
        work_dir,
        connections,
        |_| Ok(()),
    )?;
    Ok(())
}

fn stage_transsion_archive(
    archive: &PathBuf,
    extracted: &PathBuf,
    staged: &PathBuf,
    region: &str,
    system_only: bool,
) -> Result<()> {
    extract::extract_archive(archive, extracted)?;
    let _ = fs::remove_file(archive);

    if system_only {
        let layout = merge::discover_rom_layout(extracted)?;
        let base_super = layout.base_dir.join("super.img");
        if !base_super.is_file() {
            bail!(
                "super.img not found in Transsion firmware root ({})",
                layout.base_dir.display()
            );
        }
        fs::create_dir_all(staged)?;
        let parts = lp::unpack_super(&base_super, staged, true)?;
        let mut has_system = false;
        for (name, path, _) in parts {
            if name == "system" {
                has_system = true;
            } else {
                let _ = fs::remove_file(path);
            }
        }
        if !has_system {
            bail!("system partition not found inside {}", base_super.display());
        }
    } else {
        merge::merge_stock_rom(extracted, staged, region, true)?;
    }
    let _ = fs::remove_dir_all(extracted);
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Download {
            url,
            output,
            connections,
        } => download::download_url(&url, &output, connections),
        Commands::Extract { archive, out_dir } => extract::extract_archive(&archive, &out_dir),
        Commands::UnpackSuper {
            super_img,
            out_dir,
            skip_zero_stubs,
        } => {
            let parts = lp::unpack_super(&super_img, &out_dir, skip_zero_stubs)?;
            println!("[lp] Unpacked {} partition(s)", parts.len());
            Ok(())
        }
        Commands::Merge {
            extracted_dir,
            stage_dir,
            region,
            cleanup_source,
        } => {
            merge::merge_stock_rom(&extracted_dir, &stage_dir, &region, cleanup_source)?;
            Ok(())
        }
        Commands::PatchSystem { system_img, output } => {
            patch::patch_system_image(&system_img, output.as_deref())?;
            Ok(())
        }
        Commands::Build {
            stage_dir,
            output,
            device,
            codename,
            version,
            maintainer,
            zst_level,
            zip_level,
            vbmeta,
            assets_dir,
        } => {
            let cfg = pack::PackConfig {
                stage_dir,
                output,
                device,
                codename,
                version,
                maintainer,
                zst_level: zst_level.clamp(0, 22),
                zip_level: zip_level.min(9),
                vbmeta,
                assets_dir: assets_dir.unwrap_or_else(default_assets_dir),
            };
            let built = pack::build_flashable(&cfg)?;
            println!("{}", built.display());
            Ok(())
        }
        Commands::Upload {
            file,
            token,
            folder_id,
            zone,
        } => {
            let res = gofile_api::upload_file(&file, token.as_deref(), folder_id.as_deref(), &zone)?;
            println!(
                "[upload] Link: {} (server: {}, sha256: {})",
                res.download_page, res.server, res.sha256
            );
            Ok(())
        }
        Commands::ProbeGofile { zone, top } => {
            for (srv, ms) in gofile_api::rank_servers(&zone, top)? {
                println!("{}.gofile.io {}ms", srv, ms);
            }
            Ok(())
        }
        Commands::Pipeline {
            url,
            base_url,
            rom_type,
            output_mode,
            work_dir,
            output_dir,
            device,
            codename,
            version,
            region,
            maintainer,
            zst_level,
            zip_level,
            vbmeta,
            connections,
            assets_dir,
            skip_patch,
            upload,
            token,
            folder_id,
            zone,
        } => {
            fs::create_dir_all(&work_dir)?;
            fs::create_dir_all(&output_dir)?;

            let staged = work_dir.join("staged");
            let extracted = work_dir.join("extracted");
            let system_only = output_mode == OutputMode::SystemGofile;
            let base_opt = base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let effective_type = match rom_type {
                RomType::Auto => {
                    if base_opt.is_some() {
                        RomType::Incremental
                    } else {
                        RomType::Auto
                    }
                }
                other => other,
            };

            match effective_type {
                RomType::Incremental => {
                    let base = base_opt.context("--base-url is required for incremental OTA")?;
                    let ota = payload::OpenedOta::open(&url, &work_dir, connections)?;
                    stage_ota_partitions(&ota, &staged, Some(base), &work_dir, connections, system_only)?;
                }
                RomType::Ota => {
                    let ota = payload::OpenedOta::open(&url, &work_dir, connections)?;
                    stage_ota_partitions(&ota, &staged, None, &work_dir, connections, system_only)?;
                }
                RomType::Transsion => {
                    let archive = work_dir.join("stock.archive");
                    download::download_url(&url, &archive, connections)?;
                    stage_transsion_archive(&archive, &extracted, &staged, &region, system_only)?;
                }
                RomType::Auto => {
                    if let Some(ota) = payload::OpenedOta::try_open_remote(&url)? {
                        println!("[pipeline] Detected remote OTA payload.bin");
                        stage_ota_partitions(&ota, &staged, None, &work_dir, connections, system_only)?;
                    } else {
                        let archive = work_dir.join("stock.archive");
                        download::download_url(&url, &archive, connections)?;
                        if let Ok(ota) = payload::OpenedOta::open_local(&archive, true) {
                            println!("[pipeline] Detected local OTA payload.bin");
                            stage_ota_partitions(&ota, &staged, None, &work_dir, connections, system_only)?;
                        } else {
                            println!("[pipeline] Detected Transsion firmware archive");
                            stage_transsion_archive(&archive, &extracted, &staged, &region, system_only)?;
                        }
                    }
                }
            }

            let sys_img = staged.join("system.img");
            if !skip_patch {
                if !sys_img.is_file() {
                    bail!("system.img missing in staged directory: {}", sys_img.display());
                }
                patch::patch_system_image(&sys_img, None)?;
            }

            let artifact_path = match output_mode {
                OutputMode::SystemGofile => {
                    if !sys_img.is_file() {
                        bail!("system.img missing in staged directory: {}", sys_img.display());
                    }
                    let out_name = format!(
                        "{}-{}-system.img",
                        sanitize_token(&codename),
                        sanitize_token(&version)
                    );
                    let dst = output_dir.join(out_name);
                    if fs::rename(&sys_img, &dst).is_err() {
                        fs::copy(&sys_img, &dst)?;
                    }
                    let _ = fs::remove_dir_all(&staged);
                    dst
                }
                OutputMode::Flashable => {
                    let cfg = pack::PackConfig {
                        stage_dir: staged.clone(),
                        output: Some(output_dir),
                        device,
                        codename,
                        version,
                        maintainer,
                        zst_level: zst_level.clamp(0, 22),
                        zip_level: zip_level.min(9),
                        vbmeta,
                        assets_dir: assets_dir.unwrap_or_else(default_assets_dir),
                    };
                    let built = pack::build_flashable(&cfg)?;
                    let _ = fs::remove_dir_all(&staged);
                    built
                }
            };

            let sha256 = http::compute_sha256(&artifact_path)?;
            let name = artifact_path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();

            write_gh_output("output_path", &artifact_path.display().to_string());
            write_gh_output("output_name", &name);
            write_gh_output("zip_path", &artifact_path.display().to_string());
            write_gh_output("zip_name", &name);
            write_gh_output("sha256", &sha256);

            if upload {
                let res = gofile_api::upload_file(
                    &artifact_path,
                    token.as_deref(),
                    folder_id.as_deref(),
                    &zone,
                )?;
                write_gh_output("download_url", &res.download_page);
                println!(
                    "[pipeline] Published {} -> {} ({}, sha256: {})",
                    artifact_path.display(),
                    res.download_page,
                    res.server,
                    res.sha256
                );
            } else {
                println!(
                    "[pipeline] Built {} (sha256: {})",
                    artifact_path.display(),
                    sha256
                );
            }
            Ok(())
        }
    }
}
