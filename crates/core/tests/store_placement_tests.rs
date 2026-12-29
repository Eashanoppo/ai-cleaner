//! Store placement fallback and writability/ownership tests (D4).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ai_cleaner_core::fs_identity;
use ai_cleaner_core::store::{ensure_writable_store_base, fallback_store_base};
use tempfile::TempDir;

#[test]
fn fallback_is_never_the_mount_point_itself() {
    let dir = TempDir::new().unwrap();
    let mount = dir.path();
    let fb = fallback_store_base(mount);

    assert_ne!(fb, mount, "fallback must never equal the mount point");
    let rel = fb
        .strip_prefix(mount)
        .expect("fallback must sit beneath mount");
    assert!(
        rel.components().count() > 1,
        "fallback must have depth > 1 beneath mount, got {rel:?}"
    );
}

#[test]
fn fallback_is_not_a_single_segment_child_of_the_mount() {
    let dir = TempDir::new().unwrap();
    let mount = dir.path();
    let fb = fallback_store_base(mount);

    assert_ne!(fb, mount.join(".ai-cleaner"));
    assert_ne!(fb, mount.join(".ai-cleaner").join("store"));
    assert_ne!(fb, mount.join("AI-Cleaner").join("store"));

    #[cfg(target_os = "windows")]
    assert_eq!(
        fb,
        mount.join("ProgramData").join("AI-Cleaner").join("store")
    );

    #[cfg(not(target_os = "windows"))]
    assert_eq!(
        fb,
        mount
            .join(".local")
            .join("share")
            .join("ai-cleaner")
            .join("store")
    );
}

#[test]
fn fallback_on_an_unwritable_path_fails_loudly() {
    let dir = TempDir::new().unwrap();
    let ro_dir = dir.path().join("readonly-mount");
    fs::create_dir_all(&ro_dir).unwrap();

    struct PermGuard(PathBuf);
    impl Drop for PermGuard {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
            #[cfg(target_os = "windows")]
            {
                if let Ok(user) = std::env::var("USERNAME") {
                    let _ = Command::new("icacls")
                        .arg(&self.0)
                        .arg("/remove:d")
                        .arg(user)
                        .output();
                }
            }
        }
    }
    let _guard = PermGuard(ro_dir.clone());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
    }
    #[cfg(target_os = "windows")]
    {
        let user = std::env::var("USERNAME").expect("USERNAME env var on Windows");
        let out = Command::new("icacls")
            .arg(&ro_dir)
            .arg("/deny")
            .arg(format!("{user}:(OI)(CI)W"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "icacls failed to deny write access: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let candidate = ro_dir
        .join(".local")
        .join("share")
        .join("ai-cleaner")
        .join("store");
    let err = ensure_writable_store_base(&candidate)
        .expect_err("unwritable store base must fail loudly instead of returning Ok");
    assert!(!err.to_string().is_empty());

    // Confirm real fallback path shape on a secondary volume on this host if present.
    let home_fs = fs_identity::inspect_path(Path::new(".")).ok();
    for fs_info in fs_identity::list_filesystems() {
        if home_fs
            .as_ref()
            .map(|h| h.device_hex != fs_info.device_hex)
            .unwrap_or(false)
        {
            let shape = fallback_store_base(&fs_info.mount_point);
            println!(
                "real secondary filesystem mount={} -> fallback_store_base={}",
                fs_info.mount_point.display(),
                shape.display()
            );
            assert!(
                shape
                    .strip_prefix(&fs_info.mount_point)
                    .unwrap()
                    .components()
                    .count()
                    > 1
            );
            break;
        }
    }
}
