mod download;
mod extract;
mod gofile_api;
mod hosts;
mod http;
mod inspect;
mod lp;
mod merge;
mod naming;
mod pack;
mod sparse;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "transsion-maker", version, about = "Transsion stock ROM to recovery flashable ZIP builder")]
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
    Inspect {
        extracted_dir: PathBuf,
        #[arg(long)]
        report: Option<PathBuf>,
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
        work_dir: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        device: String,
        #[arg(long)]
        codename: String,
        #[arg(long)]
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
        Commands::Inspect {
            extracted_dir,
            report,
        } => {
            let md = inspect::inspect_rom_tree(&extracted_dir, report.as_deref())?;
            if report.is_none() {
                print!("{}", md);
            }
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
            upload,
            token,
            folder_id,
            zone,
        } => {
            fs::create_dir_all(&work_dir)?;
            fs::create_dir_all(&output_dir)?;

            let archive = work_dir.join("stock.archive");
            let extracted = work_dir.join("extracted");
            let staged = work_dir.join("staged");

            download::download_url(&url, &archive, connections)?;
            extract::extract_archive(&archive, &extracted)?;
            let _ = fs::remove_file(&archive);

            merge::merge_stock_rom(&extracted, &staged, &region, true)?;
            let _ = fs::remove_dir_all(&extracted);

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

            if let Ok(gh_out) = std::env::var("GITHUB_OUTPUT")
                && let Ok(mut f) = fs::OpenOptions::new().append(true).open(gh_out)
            {
                use std::io::Write;
                let _ = writeln!(f, "zip_path={}", built.display());
                let _ = writeln!(
                    f,
                    "zip_name={}",
                    built.file_name().unwrap_or_default().to_string_lossy()
                );
            }

            if upload {
                let res =
                    gofile_api::upload_file(&built, token.as_deref(), folder_id.as_deref(), &zone)?;
                println!(
                    "[pipeline] Published {} -> {} ({}, sha256: {})",
                    built.display(),
                    res.download_page,
                    res.server,
                    res.sha256
                );
            }
            Ok(())
        }
    }
}
