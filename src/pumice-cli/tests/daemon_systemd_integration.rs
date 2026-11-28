//! Integration tests for `pumice daemon install` and `pumice daemon uninstall` (`systemd --user`).

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use serde_json::Value;
    use tempfile::TempDir;
    use tokio::process::Command;

    fn pumice_bin() -> &'static str {
        env!("CARGO_BIN_EXE_pumice")
    }

    fn create_dummy_executable(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dir for dummy executable");
        }
        fs::write(path, "#!/bin/sh\nexit 0\n").expect("write dummy executable");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .expect("chmod dummy executable");
    }

    async fn run_pumice_with_env(
        socket: &Path,
        args: &[&str],
        envs: &[(&str, &str)],
    ) -> std::process::Output {
        let mut cmd = Command::new(pumice_bin());
        cmd.arg("--socket").arg(socket).args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().await.expect("spawn pumice binary")
    }

    #[tokio::test]
    async fn dry_run_renders_hardened_unit_with_json_and_human_output() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("systemd/user");
        let socket = tmp.path().join("run/pumiced.sock");
        let assets_dir = tmp.path().join("assets");
        let state_dir = tmp.path().join("state");
        let firecracker_bin = tmp.path().join("bin/firecracker");
        let pumiced_bin = tmp.path().join("bin/pumiced");

        let socket_s = socket.to_string_lossy().into_owned();
        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let assets_s = assets_dir.to_string_lossy().into_owned();
        let state_s = state_dir.to_string_lossy().into_owned();
        let fc_s = firecracker_bin.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        let json_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--dry-run",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--assets-dir",
                &assets_s,
                "--state-dir",
                &state_s,
                "--firecracker-bin",
                &fc_s,
                "--metrics-addr",
                "127.0.0.1:9090",
                "--rootfs-fs",
                "erofs",
                "--warm-create",
                "--strict-disk-checkpoint",
            ],
            &[],
        )
        .await;
        assert!(
            json_out.status.success(),
            "dry-run --json failed: {}",
            String::from_utf8_lossy(&json_out.stderr)
        );

        let parsed: Value =
            serde_json::from_slice(&json_out.stdout).expect("parse dry-run json stdout");
        assert_eq!(parsed["status"], "dry_run");
        assert_eq!(parsed["unit_name"], "pumiced.service");
        assert_eq!(
            parsed["unit_path"],
            unit_dir.join("pumiced.service").to_string_lossy().as_ref()
        );
        assert_eq!(parsed["dry_run"], true);
        assert_eq!(parsed["installed"], false);
        assert_eq!(parsed["enabled"], false);
        assert_eq!(parsed["reloaded"], false);
        assert_eq!(parsed["overwrote"], false);
        assert_eq!(parsed["strict_disk_checkpoint"], true);

        let unit = parsed["unit_content"]
            .as_str()
            .expect("unit_content must be a string");
        assert!(unit.contains("[Unit]\n"));
        assert!(unit.contains("Delegate=yes\n"));
        assert!(unit.contains("Restart=on-failure\n"));
        assert!(unit.contains("RestartSec=2\n"));
        assert!(unit.contains("NoNewPrivileges=yes\n"));
        assert!(unit.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1\n"));
        assert!(unit.contains("--metrics-addr 127.0.0.1:9090"));
        assert!(unit.contains("--rootfs-fs erofs"));
        assert!(unit.contains("--warm-create"));
        assert!(!unit.contains("--strict-disk-checkpoint"));
        assert!(unit.contains("[Install]\nWantedBy=default.target\n"));

        // Verify dry-run did not create the unit directory or unit file.
        assert!(!unit_dir.join("pumiced.service").exists());

        // Also check human output mode.
        let human_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--dry-run",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--strict-disk-checkpoint",
            ],
            &[],
        )
        .await;
        assert!(
            human_out.status.success(),
            "dry-run human failed: {}",
            String::from_utf8_lossy(&human_out.stderr)
        );
        let human_stdout = String::from_utf8_lossy(&human_out.stdout);
        assert!(human_stdout.contains("Delegate=yes"));
        assert!(human_stdout.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1"));
        assert!(human_stdout.contains(&socket_s));
    }

    #[tokio::test]
    async fn escaping_spaces_and_special_chars_in_paths() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("unit dir");
        let special_dir = tmp.path().join("my dir 100%$VAR");
        let pumiced_bin = special_dir.join("pumiced");
        let assets_dir = tmp.path().join("assets \"quoted\" \\slash");
        let state_dir = tmp.path().join("state dir");
        let socket = tmp.path().join("sock dir/pumiced.sock");

        create_dummy_executable(&pumiced_bin);

        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();
        let assets_s = assets_dir.to_string_lossy().into_owned();
        let state_s = state_dir.to_string_lossy().into_owned();

        let out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--assets-dir",
                &assets_s,
                "--state-dir",
                &state_s,
                "--metrics-addr",
                "[::1]:9090",
            ],
            &[],
        )
        .await;
        assert!(
            out.status.success(),
            "install failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let unit_text =
            fs::read_to_string(unit_dir.join("pumiced.service")).expect("read installed unit");
        // Executable path (first token of ExecStart=) must double `%` but NOT `$`
        // (systemd does not expand env vars in the executable path itself).
        let expected_bin = format!("\"{}\"", pumiced_s.replace('%', "%%"));
        assert!(
            unit_text.contains(&format!("ExecStart={expected_bin} ")),
            "expected escaped pumiced path {expected_bin} in:\n{unit_text}"
        );
        assert!(
            unit_text.contains("assets \\\"quoted\\\" \\\\slash\""),
            "expected escaped quotes/backslash in:\n{unit_text}"
        );
        assert!(unit_text.contains("--metrics-addr \"[::1]:9090\""));

        // If `systemd-analyze` is installed on the host, verify the rendered unit with special
        // characters in both executable path and arguments passes `systemd-analyze --user verify`.
        if let Ok(verify) = Command::new("systemd-analyze")
            .args(["--user", "verify"])
            .arg(unit_dir.join("pumiced.service"))
            .output()
            .await
        {
            assert!(
                verify.status.success(),
                "systemd-analyze --user verify failed: stdout={} stderr={}\nunit:\n{}",
                String::from_utf8_lossy(&verify.stdout),
                String::from_utf8_lossy(&verify.stderr),
                unit_text
            );
        }
    }

    #[tokio::test]
    async fn rejects_control_char_injection_and_non_loopback_metrics() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("units");
        let socket = tmp.path().join("pumiced.sock");
        let pumiced_bin = tmp.path().join("pumiced");
        create_dummy_executable(&pumiced_bin);

        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        // Newline injection attempt in --assets-dir.
        for bad_val in [
            "/tmp/assets\nExecStart=/bin/sh",
            "/tmp/assets\rExecStart=/bin/sh",
            "/tmp/assets\ttab",
        ] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    &pumiced_s,
                    "--assets-dir",
                    bad_val,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected injection rejection for {bad_val:?}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("control character"),
                "unexpected stderr for {bad_val:?}: {stderr}"
            );
        }

        // Newline injection attempt in --pumiced-bin.
        let bad_bin = "/tmp/pumiced\nEnvironment=LD_PRELOAD=/tmp/evil.so";
        let bin_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--dry-run",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                bad_bin,
            ],
            &[],
        )
        .await;
        assert!(!bin_out.status.success());
        assert!(
            String::from_utf8_lossy(&bin_out.stderr).contains("control character"),
            "stderr: {}",
            String::from_utf8_lossy(&bin_out.stderr)
        );

        // Non-executable --pumiced-bin must fail on real install (non-dry-run).
        let non_exec = tmp.path().join("non_exec_pumiced");
        fs::write(&non_exec, "#!/bin/sh\nexit 0\n").expect("write non-exec file");
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644 non-exec");
        let non_exec_s = non_exec.to_string_lossy().into_owned();
        let non_exec_out = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &non_exec_s,
            ],
            &[],
        )
        .await;
        assert!(
            !non_exec_out.status.success(),
            "non-executable --pumiced-bin must fail"
        );
        assert!(
            String::from_utf8_lossy(&non_exec_out.stderr).contains("not executable"),
            "stderr: {}",
            String::from_utf8_lossy(&non_exec_out.stderr)
        );

        // Quotes or backslashes in --pumiced-bin must be rejected for systemd ExecStart=.
        for bad_exec_bin in ["/tmp/a'b/pumiced", "/tmp/a\"b/pumiced", "/tmp/a\\b/pumiced"] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    bad_exec_bin,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected rejection for bad exec bin {bad_exec_bin:?}"
            );
        }

        // Non-loopback --metrics-addr rejection.
        for bad_addr in ["0.0.0.0:9090", "192.168.1.50:9090", "[::]:9090"] {
            let out = run_pumice_with_env(
                &socket,
                &[
                    "daemon",
                    "install",
                    "--dry-run",
                    "--unit-dir",
                    &unit_dir_s,
                    "--pumiced-bin",
                    &pumiced_s,
                    "--metrics-addr",
                    bad_addr,
                ],
                &[],
            )
            .await;
            assert!(
                !out.status.success(),
                "expected non-loopback rejection for {bad_addr}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("loopback"),
                "unexpected stderr for {bad_addr}: {stderr}"
            );
        }
    }

    #[tokio::test]
    async fn install_no_enable_force_overwrite_and_uninstall_roundtrip() {
        let tmp = TempDir::new().expect("create tempdir");
        let unit_dir = tmp.path().join("systemd-user");
        let unit_file = unit_dir.join("pumiced.service");
        let socket = tmp.path().join("pumiced.sock");
        let pumiced_bin = tmp.path().join("pumiced");
        create_dummy_executable(&pumiced_bin);

        let unit_dir_s = unit_dir.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        // 1. Initial --no-enable install.
        let first = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
            ],
            &[],
        )
        .await;
        assert!(
            first.status.success(),
            "first install failed: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        let first_json: Value = serde_json::from_slice(&first.stdout).expect("parse first json");
        assert_eq!(first_json["status"], "installed");
        assert_eq!(first_json["installed"], true);
        assert_eq!(first_json["enabled"], false);
        assert_eq!(first_json["reloaded"], false);
        assert_eq!(first_json["overwrote"], false);
        assert_eq!(first_json["strict_disk_checkpoint"], false);
        assert!(unit_file.is_file());

        let original_content = fs::read_to_string(&unit_file).expect("read original unit");
        assert!(!original_content.contains("PUMICE_STRICT_DISK_CHECKPOINT"));

        // 2. Duplicate install without --force must fail and leave file untouched.
        let dup = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--strict-disk-checkpoint",
            ],
            &[],
        )
        .await;
        assert!(
            !dup.status.success(),
            "duplicate install without --force must fail"
        );
        let dup_stderr = String::from_utf8_lossy(&dup.stderr);
        assert!(
            dup_stderr.contains("--force"),
            "expected --force hint in stderr: {dup_stderr}"
        );
        assert_eq!(
            fs::read_to_string(&unit_file).expect("re-read unit"),
            original_content
        );

        // 3. Overwrite with --force succeeds and updates contents.
        let forced = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--force",
                "--json",
                "--unit-dir",
                &unit_dir_s,
                "--pumiced-bin",
                &pumiced_s,
                "--strict-disk-checkpoint",
                "--warm-create",
            ],
            &[],
        )
        .await;
        assert!(
            forced.status.success(),
            "forced install failed: {}",
            String::from_utf8_lossy(&forced.stderr)
        );
        let forced_json: Value = serde_json::from_slice(&forced.stdout).expect("parse forced json");
        assert_eq!(forced_json["overwrote"], true);
        assert_eq!(forced_json["strict_disk_checkpoint"], true);
        let updated_content = fs::read_to_string(&unit_file).expect("read updated unit");
        assert!(updated_content.contains("Environment=PUMICE_STRICT_DISK_CHECKPOINT=1"));
        assert!(updated_content.contains("--warm-create"));

        // 4. Uninstall --no-reload removes unit file and reports JSON.
        let uninstall = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "uninstall",
                "--no-reload",
                "--json",
                "--unit-dir",
                &unit_dir_s,
            ],
            &[],
        )
        .await;
        assert!(
            uninstall.status.success(),
            "uninstall failed: {}",
            String::from_utf8_lossy(&uninstall.stderr)
        );
        let uninstall_json: Value =
            serde_json::from_slice(&uninstall.stdout).expect("parse uninstall json");
        assert_eq!(uninstall_json["status"], "uninstalled");
        assert_eq!(uninstall_json["unit_name"], "pumiced.service");
        assert_eq!(uninstall_json["removed"], true);
        assert_eq!(uninstall_json["disabled"], false);
        assert_eq!(uninstall_json["reloaded"], false);
        assert!(!unit_file.exists());

        // 5. Second uninstall --no-reload is idempotent.
        let uninstall_again = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "uninstall",
                "--no-reload",
                "--json",
                "--unit-dir",
                &unit_dir_s,
            ],
            &[],
        )
        .await;
        assert!(uninstall_again.status.success());
        let again_json: Value =
            serde_json::from_slice(&uninstall_again.stdout).expect("parse second uninstall json");
        assert_eq!(again_json["status"], "not_installed");
        assert_eq!(again_json["removed"], false);
    }

    #[tokio::test]
    async fn default_unit_dir_uses_xdg_config_home_and_reports_bus_error_when_unavailable() {
        let tmp = TempDir::new().expect("create tempdir");
        let xdg_config = tmp.path().join("xdg-config");
        let socket = tmp.path().join("pumiced.sock");
        let pumiced_bin = tmp.path().join("pumiced");
        create_dummy_executable(&pumiced_bin);

        let xdg_s = xdg_config.to_string_lossy().into_owned();
        let pumiced_s = pumiced_bin.to_string_lossy().into_owned();

        // Without --unit-dir, unit goes into $XDG_CONFIG_HOME/systemd/user/pumiced.service.
        let no_enable = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--json",
                "--pumiced-bin",
                &pumiced_s,
            ],
            &[("XDG_CONFIG_HOME", &xdg_s)],
        )
        .await;
        assert!(
            no_enable.status.success(),
            "xdg install failed: {}",
            String::from_utf8_lossy(&no_enable.stderr)
        );
        let expected_unit: PathBuf = xdg_config.join("systemd/user/pumiced.service");
        assert!(expected_unit.is_file());

        // When XDG_CONFIG_HOME is empty, fallback is $HOME/.config/systemd/user/pumiced.service.
        let home_dir = tmp.path().join("home-dir");
        let home_s = home_dir.to_string_lossy().into_owned();
        let home_install = run_pumice_with_env(
            &socket,
            &[
                "daemon",
                "install",
                "--no-enable",
                "--pumiced-bin",
                &pumiced_s,
            ],
            &[("XDG_CONFIG_HOME", ""), ("HOME", &home_s)],
        )
        .await;
        assert!(
            home_install.status.success(),
            "HOME fallback install failed: {}",
            String::from_utf8_lossy(&home_install.stderr)
        );
        assert!(
            home_dir
                .join(".config/systemd/user/pumiced.service")
                .is_file()
        );

        // Without --no-enable and with bogus user bus env, install writes file and emits clear diagnostic.
        let bus_fail = run_pumice_with_env(
            &socket,
            &["daemon", "install", "--force", "--pumiced-bin", &pumiced_s],
            &[
                ("XDG_CONFIG_HOME", &xdg_s),
                ("XDG_RUNTIME_DIR", "/nonexistent/pumice-test-runtime"),
                (
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/nonexistent/pumice-test-dbus",
                ),
            ],
        )
        .await;
        assert!(!bus_fail.status.success());
        let stderr = String::from_utf8_lossy(&bus_fail.stderr);
        assert!(
            stderr.contains("--no-enable") || stderr.contains("systemctl"),
            "expected clear systemctl/user-bus diagnostic, got: {stderr}"
        );

        // Uninstall without --no-reload and bogus user bus env reports --no-reload diagnostic.
        let uninstall_bus_fail = run_pumice_with_env(
            &socket,
            &["daemon", "uninstall"],
            &[
                ("XDG_CONFIG_HOME", &xdg_s),
                ("XDG_RUNTIME_DIR", "/nonexistent/pumice-test-runtime"),
                (
                    "DBUS_SESSION_BUS_ADDRESS",
                    "unix:path=/nonexistent/pumice-test-dbus",
                ),
            ],
        )
        .await;
        assert!(!uninstall_bus_fail.status.success());
        let uninstall_stderr = String::from_utf8_lossy(&uninstall_bus_fail.stderr);
        assert!(
            uninstall_stderr.contains("--no-reload") || uninstall_stderr.contains("systemctl"),
            "expected clear systemctl/user-bus diagnostic on uninstall, got: {uninstall_stderr}"
        );
    }
}
