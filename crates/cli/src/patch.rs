use crate::sparse::SparseView;
use anyhow::{Context, Result, bail};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const TARGET_PROP_OLD: &str = "ro.vendor.tran.anti.crack.p7.support=1";
const TARGET_PROP_NEW: &str = "ro.vendor.tran.anti.crack.p7.support=0";

const INIT_RC_CANDIDATES: &[&str] = &[
    "system/etc/init/hw/init.rc",
    "system/system/etc/init/hw/init.rc",
    "etc/init/hw/init.rc",
];

const FILE_CONTEXTS_CANDIDATES: &[&str] = &[
    "system/etc/selinux/plat_file_contexts",
    "system/system/etc/selinux/plat_file_contexts",
    "etc/selinux/plat_file_contexts",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Erofs,
    Ext4,
}

pub fn detect_fs_kind(head: &[u8]) -> Option<FsKind> {
    if head.len() >= 1028 && &head[1024..1028] == b"\xe2\xe1\xf5\xe0" {
        return Some(FsKind::Erofs);
    }
    if head.len() >= 1082 && &head[1080..1082] == b"\x53\xef" {
        return Some(FsKind::Ext4);
    }
    None
}

pub fn patch_init_rc_text(text: &str) -> Result<(String, bool)> {
    if text.contains(TARGET_PROP_OLD) {
        let updated = text.replacen(TARGET_PROP_OLD, TARGET_PROP_NEW, 1);
        return Ok((updated, true));
    }
    if text.contains(TARGET_PROP_NEW) {
        return Ok((text.to_string(), false));
    }
    bail!("property {} not found in init.rc", TARGET_PROP_OLD);
}

fn is_sparse_file(path: &Path) -> Result<bool> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    Ok(n == 4 && magic == [0x3a, 0xff, 0x26, 0xed])
}

fn unsparse_to_raw(src: &Path, dst: &Path) -> Result<()> {
    let view = SparseView::open(src)?;
    let total = view.virtual_size();
    let mut out = BufWriter::with_capacity(4 * 1024 * 1024, File::create(dst)?);
    let chunk_size: u64 = 4 * 1024 * 1024;
    let mut buf = vec![0u8; chunk_size as usize];
    let mut off = 0u64;
    while off < total {
        let len = (total - off).min(chunk_size) as usize;
        view.read_at(off, &mut buf[..len])?;
        out.write_all(&buf[..len])?;
        off += len as u64;
    }
    out.flush()?;
    Ok(())
}

fn read_header(path: &Path) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 2048];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn find_init_rc(root: &Path) -> Option<(PathBuf, &'static str)> {
    for &rel in INIT_RC_CANDIDATES {
        let cand = root.join(rel);
        if cand.is_file() {
            return Some((cand, rel));
        }
    }
    None
}

fn find_file_contexts(root: &Path) -> Option<PathBuf> {
    for &rel in FILE_CONTEXTS_CANDIDATES {
        let cand = root.join(rel);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<()> {
    let out = cmd
        .output()
        .with_context(|| format!("failed to spawn {}", label))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "{} failed ({}):\n{}\n{}",
            label,
            out.status,
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(())
}

fn patch_erofs(raw_img: &Path, out_img: &Path) -> Result<()> {
    let tmp = TempDir::new()?;
    let unpack_dir = tmp.path().join("system_root");
    fs::create_dir_all(&unpack_dir)?;

    let fsck_status = Command::new("fsck.erofs")
        .arg(format!("--extract={}", unpack_dir.display()))
        .arg(raw_img)
        .output()
        .context("failed to run fsck.erofs (install erofs-utils)")?;
    if !fsck_status.status.success() {
        let stderr = String::from_utf8_lossy(&fsck_status.stderr);
        bail!("fsck.erofs unpack failed: {}", stderr.trim());
    }

    let (rc_path, rel) = find_init_rc(&unpack_dir).ok_or_else(|| {
        anyhow::anyhow!(
            "init.rc not found inside unpacked EROFS system.img (checked {:?})",
            INIT_RC_CANDIDATES
        )
    })?;

    let orig = fs::read_to_string(&rc_path)
        .with_context(|| format!("failed to read {}", rc_path.display()))?;
    let (patched, changed) = patch_init_rc_text(&orig)?;
    if changed {
        fs::write(&rc_path, patched.as_bytes())?;
        println!("[patch] Updated {} -> {}", TARGET_PROP_OLD, rel);
    } else {
        println!("[patch] Already patched in {}", rel);
    }

    let repacked = tmp.path().join("system_repacked.img");
    let mut mkfs = Command::new("mkfs.erofs");
    mkfs.arg("-zlz4hc");
    if let Some(fc) = find_file_contexts(&unpack_dir) {
        mkfs.arg(format!("--file-contexts={}", fc.display()));
    }
    mkfs.arg(&repacked).arg(&unpack_dir);
    run_checked(&mut mkfs, "mkfs.erofs")?;

    if out_img.exists() {
        let _ = fs::remove_file(out_img);
    }
    if fs::rename(&repacked, out_img).is_err() {
        fs::copy(&repacked, out_img)?;
    }
    Ok(())
}

fn can_sudo_nopass() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .status()
        .is_ok_and(|s| s.success())
}

fn patch_ext4_via_mount(raw_img: &Path, use_sudo: bool) -> Result<bool> {
    let tmp = TempDir::new()?;
    let mnt = tmp.path().join("mnt");
    fs::create_dir_all(&mnt)?;

    let mut mount_cmd = if use_sudo {
        let mut c = Command::new("sudo");
        c.args(["-n", "mount", "-o", "loop,rw"]);
        c
    } else {
        let mut c = Command::new("mount");
        c.args(["-o", "loop,rw"]);
        c
    };
    mount_cmd.arg(raw_img).arg(&mnt);
    if !mount_cmd.status().is_ok_and(|s| s.success()) {
        return Ok(false);
    }

    let patch_res = (|| -> Result<()> {
        let (rc_path, rel) = find_init_rc(&mnt).ok_or_else(|| {
            anyhow::anyhow!(
                "init.rc not found inside mounted EXT4 system.img (checked {:?})",
                INIT_RC_CANDIDATES
            )
        })?;
        let orig = if use_sudo {
            let out = Command::new("sudo")
                .arg("-n")
                .arg("cat")
                .arg(&rc_path)
                .output()?;
            if !out.status.success() {
                bail!("sudo cat init.rc failed");
            }
            String::from_utf8(out.stdout)?
        } else {
            fs::read_to_string(&rc_path)?
        };
        let (patched, changed) = patch_init_rc_text(&orig)?;
        if changed {
            let staged_rc = tmp.path().join("init.rc.patched");
            fs::write(&staged_rc, patched.as_bytes())?;
            if use_sudo {
                let mut cp = Command::new("sudo");
                cp.args(["-n", "cp"])
                    .arg(&staged_rc)
                    .arg(&rc_path);
                run_checked(&mut cp, "sudo cp init.rc")?;
            } else {
                fs::write(&rc_path, patched.as_bytes())?;
            }
            println!("[patch] Updated {} -> {}", TARGET_PROP_OLD, rel);
        } else {
            println!("[patch] Already patched in {}", rel);
        }
        Ok(())
    })();

    let mut umount_cmd = if use_sudo {
        let mut c = Command::new("sudo");
        c.args(["-n", "umount"]);
        c
    } else {
        Command::new("umount")
    };
    let _ = umount_cmd.arg(&mnt).status();

    patch_res?;
    Ok(true)
}

fn patch_ext4_via_debugfs(raw_img: &Path) -> Result<()> {
    let tmp = TempDir::new()?;
    let mut found_rel = None;
    let dump_rc = tmp.path().join("init.rc.orig");

    for &rel in INIT_RC_CANDIDATES {
        let spec = format!("dump /{} {}", rel, dump_rc.display());
        let out = Command::new("debugfs")
            .args(["-R", &spec])
            .arg(raw_img)
            .output()
            .context("failed to run debugfs (install e2fsprogs)")?;
        if out.status.success() && dump_rc.is_file() && fs::metadata(&dump_rc)?.len() > 0 {
            found_rel = Some(rel);
            break;
        }
    }

    let rel = found_rel.ok_or_else(|| {
        anyhow::anyhow!(
            "init.rc not found inside EXT4 system.img via debugfs (checked {:?})",
            INIT_RC_CANDIDATES
        )
    })?;

    let orig = fs::read_to_string(&dump_rc)?;
    let (patched, changed) = patch_init_rc_text(&orig)?;
    if changed {
        let patched_rc = tmp.path().join("init.rc.patched");
        fs::write(&patched_rc, patched.as_bytes())?;
        let rm_cmd = format!("rm /{}", rel);
        let write_cmd = format!("write {} /{}", patched_rc.display(), rel);
        let mut rm = Command::new("debugfs");
        rm.args(["-w", "-R", &rm_cmd]).arg(raw_img);
        run_checked(&mut rm, "debugfs rm")?;
        let mut wr = Command::new("debugfs");
        wr.args(["-w", "-R", &write_cmd]).arg(raw_img);
        run_checked(&mut wr, "debugfs write")?;
        println!("[patch] Updated {} -> /{}", TARGET_PROP_OLD, rel);
    } else {
        println!("[patch] Already patched in /{}", rel);
    }
    Ok(())
}

fn patch_ext4(raw_img: &Path, out_img: &Path) -> Result<()> {
    let work_img = if raw_img == out_img {
        raw_img.to_path_buf()
    } else {
        fs::copy(raw_img, out_img)?;
        out_img.to_path_buf()
    };

    let use_sudo = can_sudo_nopass();
    if !patch_ext4_via_mount(&work_img, false)?
        && (!use_sudo || !patch_ext4_via_mount(&work_img, true)?)
    {
        patch_ext4_via_debugfs(&work_img)?;
    }

    let e2fsck = Command::new("e2fsck")
        .args(["-fy"])
        .arg(&work_img)
        .output();
    if let Ok(out) = e2fsck {
        let code = out.status.code().unwrap_or(1);
        if code > 2 {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("e2fsck failed (code {}): {}", code, stderr.trim());
        }
    }
    Ok(())
}

pub fn patch_system_image(system_img: &Path, output: Option<&Path>) -> Result<PathBuf> {
    if !system_img.is_file() {
        bail!("system.img not found: {}", system_img.display());
    }

    let out_path = output.unwrap_or(system_img).to_path_buf();
    let tmp = TempDir::new()?;
    let raw_src = if is_sparse_file(system_img)? {
        let raw_tmp = tmp.path().join("system.raw.img");
        println!("[patch] Unsparsing {}...", system_img.display());
        unsparse_to_raw(system_img, &raw_tmp)?;
        raw_tmp
    } else {
        system_img.to_path_buf()
    };

    let head = read_header(&raw_src)?;
    let kind = detect_fs_kind(&head).ok_or_else(|| {
        anyhow::anyhow!(
            "unsupported filesystem in {} (expected EROFS or EXT4)",
            system_img.display()
        )
    })?;

    match kind {
        FsKind::Erofs => {
            println!("[patch] Detected EROFS system.img; unpacking, patching init.rc, and repacking...");
            patch_erofs(&raw_src, &out_path)?;
        }
        FsKind::Ext4 => {
            println!("[patch] Detected EXT4 system.img; patching init.rc...");
            patch_ext4(&raw_src, &out_path)?;
        }
    }

    println!("[patch] Patched system image ready: {}", out_path.display());
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_erofs_and_ext4_headers() {
        let mut erofs = vec![0u8; 2048];
        erofs[1024..1028].copy_from_slice(b"\xe2\xe1\xf5\xe0");
        assert_eq!(detect_fs_kind(&erofs), Some(FsKind::Erofs));

        let mut ext4 = vec![0u8; 2048];
        ext4[1080..1082].copy_from_slice(b"\x53\xef");
        assert_eq!(detect_fs_kind(&ext4), Some(FsKind::Ext4));

        let empty = vec![0u8; 2048];
        assert_eq!(detect_fs_kind(&empty), None);
    }

    #[test]
    fn patches_anticrack_property_in_init_rc() {
        let src = "on init\n    setprop ro.vendor.tran.anti.crack.p7.support=1\n";
        let (out, changed) = patch_init_rc_text(src).unwrap();
        assert!(changed);
        assert!(out.contains("ro.vendor.tran.anti.crack.p7.support=0"));
        assert!(!out.contains("ro.vendor.tran.anti.crack.p7.support=1"));

        let (out2, changed2) = patch_init_rc_text(&out).unwrap();
        assert!(!changed2);
        assert_eq!(out2, out);

        assert!(patch_init_rc_text("on init\n").is_err());
    }
}
