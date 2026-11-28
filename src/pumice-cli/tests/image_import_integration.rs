//! Integration tests for offline OCI image import (`pumice image import|ls|inspect|rm`) and
//! `--warm` baseline capture.

mod common;

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use tar::{Builder, EntryType, Header};

fn make_tar(entries: &[(&str, EntryType, &[u8], Option<&str>)], gzip: bool) -> Vec<u8> {
    let mut raw = Vec::new();
    {
        let mut builder = Builder::new(&mut raw);
        for (path, kind, body, link) in entries {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(*kind);
            hdr.set_size(if matches!(kind, EntryType::Regular) {
                body.len() as u64
            } else {
                0
            });
            hdr.set_mode(0o755);
            hdr.set_cksum();
            if let Some(target) = link {
                builder.append_link(&mut hdr, path, target).unwrap();
            } else {
                builder.append_data(&mut hdr, path, *body).unwrap();
            }
        }
        builder.finish().unwrap();
    }
    if gzip {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&raw).unwrap();
        gz.finish().unwrap()
    } else {
        raw
    }
}

fn build_docker_save_tgz(dest: &Path) {
    let layer1 = make_tar(
        &[
            ("usr/sbin", EntryType::Directory, b"", None),
            ("sbin", EntryType::Symlink, b"", Some("/usr/sbin")),
            ("app", EntryType::Directory, b"", None),
            ("app/keep.txt", EntryType::Regular, b"hello-oci\n", None),
            ("app/stale.txt", EntryType::Regular, b"remove-me\n", None),
        ],
        false,
    );
    let layer2 = make_tar(
        &[
            ("app/.wh.stale.txt", EntryType::Regular, b"", None),
            ("app/added.txt", EntryType::Regular, b"layer2\n", None),
        ],
        true,
    );

    let config_json = serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": [
                "PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
                "SWE_BENCH_REPO=pumice/demo"
            ],
            "WorkingDir": "/app",
            "Entrypoint": ["/bin/sh"],
            "Cmd": ["-c", "echo hi"]
        }
    })
    .to_string()
    .into_bytes();

    let manifest_json = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": ["demo/swe:v1"],
        "Layers": ["layers/l1.tar", "layers/l2.tar.gz"]
    }])
    .to_string()
    .into_bytes();

    let outer = make_tar(
        &[
            ("config.json", EntryType::Regular, &config_json, None),
            ("manifest.json", EntryType::Regular, &manifest_json, None),
            ("layers/l1.tar", EntryType::Regular, &layer1, None),
            ("layers/l2.tar.gz", EntryType::Regular, &layer2, None),
        ],
        true,
    );
    fs::write(dest, outer).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn image_import_ls_inspect_warm_and_rm_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let images_dir = tmp.path().join("images");
        let fake_agent = tmp.path().join("pumice-agent");
        let fake_kernel = tmp.path().join("vmlinux");
        let docker_tgz = tmp.path().join("demo-swe.tar.gz");

        fs::write(&fake_agent, b"\x7fELF-fake-static-pumice-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&fake_kernel, b"fake-vmlinux-kernel-image").unwrap();
        build_docker_save_tgz(&docker_tgz);

        let server = common::MockServer::start().await;
        let pumice_bin = env!("CARGO_BIN_EXE_pumice");

        // 1. Import Docker-save .tar.gz with --warm against the mock UDS gRPC server.
        let import_out = tokio::process::Command::new(pumice_bin)
            .args([
                "--socket",
                server.socket_path.to_str().unwrap(),
                "--json",
                "image",
                "import",
                docker_tgz.to_str().unwrap(),
                "--name",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
                "--warm",
                "--checkpoint-name",
                "demo-c0",
            ])
            .output()
            .await
            .expect("run pumice image import");
        assert!(
            import_out.status.success(),
            "import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&import_out.stdout),
            String::from_utf8_lossy(&import_out.stderr)
        );
        let summary: Value = serde_json::from_slice(&import_out.stdout).unwrap();
        assert_eq!(summary["name"], "demo-swe");
        assert_eq!(summary["working_dir"], "/app");
        assert_eq!(summary["env_count"], 2);
        assert_eq!(summary["layers"]["layer_count"], 2);
        assert_eq!(summary["layers"]["whiteouts_applied"], 1);
        assert!(
            summary["rootfs_size_bytes"]
                .as_u64()
                .unwrap()
                .is_multiple_of(2 * 1024 * 1024),
            "rootfs must be 2 MiB aligned"
        );
        let warm_cp = summary["warm_checkpoint_id"].as_str().unwrap();
        assert!(warm_cp.starts_with("ckpt-"), "warm_cp={warm_cp}");

        // Verify debugfs sees baked /sbin/pumice-agent (via /usr/sbin), /etc/pumice/env, and
        // whiteout applied.
        let rootfs_img = images_dir.join("demo-swe/rootfs.ext4");
        let dbg = Command::new("debugfs")
            .args([
                "-R",
                "cat /etc/pumice/workdir",
                rootfs_img.to_str().unwrap(),
            ])
            .output()
            .expect("run debugfs");
        assert!(dbg.status.success());
        assert_eq!(String::from_utf8_lossy(&dbg.stdout).trim(), "/app");

        let dbg_agent = Command::new("debugfs")
            .args([
                "-R",
                "cat /usr/sbin/pumice-agent",
                rootfs_img.to_str().unwrap(),
            ])
            .output()
            .expect("run debugfs agent check");
        assert!(dbg_agent.status.success());
        assert_eq!(dbg_agent.stdout, b"\x7fELF-fake-static-pumice-agent");

        let dbg_stale = Command::new("debugfs")
            .args(["-R", "ls /app", rootfs_img.to_str().unwrap()])
            .output()
            .expect("run debugfs ls /app");
        let app_ls = String::from_utf8_lossy(&dbg_stale.stdout);
        assert!(app_ls.contains("keep.txt"), "app_ls={app_ls}");
        assert!(app_ls.contains("added.txt"), "app_ls={app_ls}");
        assert!(!app_ls.contains("stale.txt"), "whiteout failed: {app_ls}");

        // 2. `pumice image ls --json`
        let ls_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "ls",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(ls_out.status.success());
        let list: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["name"], "demo-swe");

        // 3. `pumice image inspect demo-swe --json`
        let inspect_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "inspect",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(inspect_out.status.success());
        let inspected: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
        assert_eq!(
            inspected["image_config"]["env"]["SWE_BENCH_REPO"],
            "pumice/demo"
        );
        assert_eq!(inspected["image_config"]["working_dir"], "/app");

        // 4. `pumice sandbox create --image demo-swe` resolves imported image dir cleanly.
        let create_out = tokio::process::Command::new(pumice_bin)
            .args([
                "--socket",
                server.socket_path.to_str().unwrap(),
                "--json",
                "sandbox",
                "create",
                "--image",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .await
            .unwrap();
        assert!(
            create_out.status.success(),
            "sandbox create --image failed: {}",
            String::from_utf8_lossy(&create_out.stderr)
        );

        // 5. `pumice image rm demo-swe --json`
        let rm_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "rm",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(rm_out.status.success());
        assert!(!images_dir.join("demo-swe").exists());
    }

    #[test]
    fn imports_high_inode_density_and_zero_mode_oci_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = tmp.path().join("oci-dense");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        // Build a layer with 5,500 tiny files (> default 4,096 inodes on a 64 MiB ext4), plus a
        // `0000` `/etc/shadow` regular file and `0000` `/var/empty` directory.
        let mut raw_tar = Vec::new();
        {
            let mut builder = Builder::new(&mut raw_tar);
            let mut dir_hdr = Header::new_gnu();
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_mode(0o000);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "var/empty", &b""[..])
                .unwrap();

            let mut shadow_hdr = Header::new_gnu();
            shadow_hdr.set_entry_type(EntryType::Regular);
            shadow_hdr.set_size(6);
            shadow_hdr.set_mode(0o000);
            shadow_hdr.set_cksum();
            builder
                .append_data(&mut shadow_hdr, "etc/shadow", &b"root::"[..])
                .unwrap();

            for i in 0..5500u32 {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(EntryType::Regular);
                hdr.set_size(2);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                let path = format!("opt/pkg/d{:02}/f{:04}.py", i / 100, i);
                builder.append_data(&mut hdr, path, &b"#\n"[..]).unwrap();
            }
            builder.finish().unwrap();
        }

        let sha = |b: &[u8]| -> String {
            use sha2::{Digest, Sha256};
            let d = Sha256::digest(b);
            d.iter().map(|x| format!("{x:02x}")).collect()
        };
        let layer_sha = sha(&raw_tar);
        fs::write(blobs.join(&layer_sha), &raw_tar).unwrap();

        let cfg_bytes = serde_json::json!({
            "architecture": pumice_cli::oci::host_oci_arch(),
            "os": "linux",
            "config": { "WorkingDir": "/opt/pkg" }
        })
        .to_string()
        .into_bytes();
        let cfg_sha = sha(&cfg_bytes);
        fs::write(blobs.join(&cfg_sha), &cfg_bytes).unwrap();

        let man_bytes = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "digest": format!("sha256:{cfg_sha}") },
            "layers": [{ "digest": format!("sha256:{layer_sha}") }]
        })
        .to_string()
        .into_bytes();
        let man_sha = sha(&man_bytes);
        fs::write(blobs.join(&man_sha), &man_bytes).unwrap();

        let idx_bytes = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{man_sha}"),
                "platform": { "architecture": pumice_cli::oci::host_oci_arch(), "os": "linux" }
            }]
        });
        fs::write(layout.join("index.json"), idx_bytes.to_string()).unwrap();

        let fake_agent = tmp.path().join("pumice-agent");
        fs::write(&fake_agent, b"\x7fELF-fake-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        let fake_kernel = tmp.path().join("vmlinux");
        fs::write(&fake_kernel, b"fake-vmlinux").unwrap();

        let images_dir = tmp.path().join("images");
        let pumice_bin = env!("CARGO_BIN_EXE_pumice");
        let out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "import",
                layout.to_str().unwrap(),
                "--name",
                "dense-py",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .expect("run dense image import");
        assert!(
            out.status.success(),
            "dense image import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(summary["layers"]["files_extracted"], 5501);
        assert!(
            summary["rootfs_size_bytes"]
                .as_u64()
                .unwrap()
                .is_multiple_of(2 * 1024 * 1024)
        );
    }

    #[test]
    fn imports_oci_image_as_2mib_aligned_dax_erofs_when_tooling_available() {
        let has_host_mkfs = Command::new("mkfs.erofs")
            .arg("--help")
            .output()
            .is_ok_and(|o| o.status.success());
        let has_docker = Command::new("docker")
            .arg("info")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_host_mkfs && !has_docker {
            eprintln!(
                "skipping EROFS OCI import test: neither mkfs.erofs nor docker daemon available"
            );
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let images_dir = tmp.path().join("images");
        let fake_agent = tmp.path().join("pumice-agent");
        let fake_kernel = tmp.path().join("vmlinux");
        let docker_tgz = tmp.path().join("demo-erofs.tar.gz");

        fs::write(&fake_agent, b"\x7fELF-fake-static-pumice-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&fake_kernel, b"fake-vmlinux-kernel-image").unwrap();
        build_docker_save_tgz(&docker_tgz);

        let pumice_bin = env!("CARGO_BIN_EXE_pumice");
        let import_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "import",
                docker_tgz.to_str().unwrap(),
                "--name",
                "demo-erofs",
                "--fs",
                "erofs",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .expect("run pumice image import --fs erofs");
        assert!(
            import_out.status.success(),
            "erofs import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&import_out.stdout),
            String::from_utf8_lossy(&import_out.stderr)
        );

        let summary: Value = serde_json::from_slice(&import_out.stdout).unwrap();
        assert_eq!(summary["name"], "demo-erofs");
        assert_eq!(summary["rootfs_fs"], "erofs");
        assert!(
            summary["rootfs_size_bytes"]
                .as_u64()
                .unwrap()
                .is_multiple_of(2 * 1024 * 1024)
        );

        let image_dir = images_dir.join("demo-erofs");
        let erofs_img = image_dir.join("rootfs.erofs");
        assert!(erofs_img.is_file());
        assert!(!image_dir.join("rootfs.ext4").exists());

        pumice_cli::image_build::validate_erofs_dax_superblock(&erofs_img)
            .expect("imported rootfs.erofs must pass DAX superblock validation");

        let verified = pumice_daemon::doctor::verify_assets_with_fs(
            &image_dir,
            pumice_daemon::doctor::RootfsFsMode::Auto,
        )
        .expect("daemon doctor verify_assets_with_fs must accept imported EROFS image");
        assert_eq!(verified.rootfs_path.file_name().unwrap(), "rootfs.erofs");
        assert!(verified.kernel_cmdline.contains("rootfstype=erofs"));

        let inspect_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "inspect",
                "demo-erofs",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(inspect_out.status.success());
        let inspected: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
        assert_eq!(inspected["rootfs_fs"], "erofs");
        assert!(
            inspected["kernel_cmdline"]
                .as_str()
                .unwrap()
                .contains("rootfstype=erofs")
        );

        // Relative `--images-dir` must work with Docker fallback (`-v` requires absolute host
        // paths).
        let rel_import_out = Command::new(pumice_bin)
            .current_dir(tmp.path())
            .args([
                "--json",
                "image",
                "import",
                docker_tgz.to_str().unwrap(),
                "--name",
                "demo-erofs-rel",
                "--fs",
                "erofs",
                "--images-dir",
                "rel-images",
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .expect("run pumice image import --fs erofs with relative --images-dir");
        assert!(
            rel_import_out.status.success(),
            "relative --images-dir erofs import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&rel_import_out.stdout),
            String::from_utf8_lossy(&rel_import_out.stderr)
        );
        let rel_erofs = tmp.path().join("rel-images/demo-erofs-rel/rootfs.erofs");
        pumice_cli::image_build::validate_erofs_dax_superblock(&rel_erofs)
            .expect("relative-dir imported rootfs.erofs must pass DAX superblock validation");
    }
}
