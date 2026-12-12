use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use xfetch_layer_api::{LayerDescription, LayerRequest, LayerResponse};

fn call(request: &LayerRequest) -> Vec<u8> {
    call_with(
        Command::new(env!("CARGO_BIN_EXE_xfetch-layer-security")),
        request,
    )
}

fn call_with(mut command: Command, request: &LayerRequest) -> Vec<u8> {
    let output = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(request).unwrap())?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(output.status.success());
    output.stdout
}

fn inventory(args: &[&str]) -> LayerResponse {
    serde_json::from_slice(&call(&inventory_request(args))).unwrap()
}

fn inventory_request(args: &[&str]) -> LayerRequest {
    let argv = std::iter::once("inventory")
        .chain(args.iter().copied())
        .map(str::to_owned)
        .collect();
    let mut request = LayerRequest::command("security", "security", argv);
    request
        .env
        .insert("XFETCH_VERSION".to_string(), "1.0.5".to_string());
    request
}

fn successful(response: LayerResponse) -> String {
    assert_eq!(response.exit_code, 0, "{}", response.stderr);
    assert!(response.stderr.is_empty());
    response.stdout
}

#[test]
fn describes_one_layer_and_accepts_help() {
    let request = LayerRequest::describe("security", None);
    let description: LayerDescription = serde_json::from_slice(&call(&request)).unwrap();
    assert_eq!(description.name, "security");
    assert_eq!(description.commands[0].name, "security inventory");
    assert!(description.hooks.is_empty());
    assert!(successful(inventory(&["--help"])).contains("verify"));
    assert_eq!(inventory(&["verify"]).exit_code, 2);
}

#[test]
fn collects_only_versioned_inventory_fields() {
    let report: Value = serde_json::from_str(&successful(inventory(&[]))).unwrap();
    let schema: Value = serde_json::from_str(&successful(inventory(&["schema"]))).unwrap();
    assert_eq!(report["os"], std::env::consts::OS);
    assert_eq!(report["process_architecture"], std::env::consts::ARCH);
    assert_eq!(report["xfetch_version"], "1.0.5");
    assert_eq!(report["schema_version"], 1);
    assert!(report["memory_total_bytes"].as_u64().unwrap() > 0);
    assert!(
        report["kernel_release"]
            .as_str()
            .is_some_and(|release| !release.is_empty())
    );
    assert!(
        report
            .as_object()
            .unwrap()
            .keys()
            .eq(schema["properties"].as_object().unwrap().keys())
    );
}

#[test]
fn missing_openssh_allows_collection_but_blocks_signing_and_verification() {
    let directory = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| -> LayerResponse {
        let mut command = Command::new(env!("CARGO_BIN_EXE_xfetch-layer-security"));
        command.env_remove("PATH");
        serde_json::from_slice(&call_with(command, &inventory_request(args))).unwrap()
    };

    let report = directory.path().join("inventory.json");
    let collected = successful(run(&[]));
    let inventory: Value = serde_json::from_str(&collected).unwrap();
    assert_eq!(inventory["schema_version"], 1);
    std::fs::write(&report, collected).unwrap();

    // Existing files let both operations reach the OpenSSH lookup.
    let fixture = directory.path().join("placeholder");
    std::fs::write(&fixture, "test").unwrap();
    let signed = run(&["sign", path(&report), "--key", path(&fixture)]);
    let verified = run(&[
        "verify",
        path(&report),
        "--signature",
        path(&fixture),
        "--allowed-signers",
        path(&fixture),
        "--identity",
        "ci@example.org",
    ]);
    let compared = run(&[
        "compare",
        path(&report),
        path(&report),
        "--before-signature",
        path(&fixture),
        "--after-signature",
        path(&fixture),
        "--allowed-signers",
        path(&fixture),
        "--identity",
        "ci@example.org",
    ]);
    for response in [signed, verified, compared] {
        assert_eq!(response.exit_code, 1);
        assert!(response.stdout.is_empty());
        assert!(
            response.stderr.contains("ssh-keygen was not found"),
            "{}",
            response.stderr
        );
    }
}

#[test]
fn invalid_arguments_do_not_echo_control_characters() {
    let response = inventory(&["--unknown\noption"]);
    assert_eq!(response.exit_code, 2);
    assert!(response.stdout.is_empty());
    assert!(!response.stderr.contains('\n'));
    assert!(response.stderr.contains("--help"));
}

#[test]
fn metadata_errors_keep_path_controls_visible() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing\nfile\u{202e}");
    let request = LayerRequest::command(
        "security",
        "security",
        vec!["metadata".into(), path(&missing).into()],
    );
    let response: LayerResponse = serde_json::from_slice(&call(&request)).unwrap();
    assert_eq!(response.exit_code, 1);
    assert!(response.stdout.is_empty());
    assert!(response.stderr.contains(r"missing\nfile\u{202e}"));
}

#[test]
fn catalog_matches_the_manifest_and_package() {
    let manifest: Value = serde_json::from_str(include_str!("../xfetch-layer.json")).unwrap();
    let catalog: Value = serde_json::from_str(include_str!("../index.json")).unwrap();
    assert_eq!(catalog["schema_version"], 1);
    assert_eq!(catalog["catalog_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(manifest["description"], env!("CARGO_PKG_DESCRIPTION"));
    let entries = catalog["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["path"], ".");
    assert_eq!(entries[0]["install"], "security");
    for key in [
        "name",
        "version",
        "description",
        "kind",
        "runtime",
        "sdk_version",
        "min_xfetch_version",
    ] {
        assert_eq!(manifest[key], entries[0][key], "{key}");
    }
}

#[test]
fn signs_verifies_and_compares_exact_report_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let at = |name| directory.path().join(name);
    let key = at("test key");
    let output = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .output()
        .expect("install OpenSSH client to run the signature tests");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let trust = at("allowed signers");
    let public_key = std::fs::read_to_string(at("test key.pub")).unwrap();
    std::fs::write(&trust, format!("ci@example.org {public_key}")).unwrap();
    let before = at("before.json");
    let after = at("after.json");
    let before_sig = at("before.sig");
    let after_sig = at("after.sig");
    let mut report: Value = json!({
        "schema_version": 1, "xfetch_version": "1.0.5", "os": "linux",
        "distribution_id": "debian", "kernel_release": "6.1.0",
        "process_architecture": "x86_64", "memory_total_bytes": 4096
    });
    write_report(&before, &report);
    report["memory_total_bytes"] = json!(8192);
    write_report(&after, &report);

    for (report, sig) in [(&before, &before_sig), (&after, &after_sig)] {
        let signature = successful(inventory(&["sign", path(report), "--key", path(&key)]));
        assert!(signature.starts_with("-----BEGIN SSH SIGNATURE-----"));
        std::fs::write(sig, signature).unwrap();
    }

    let verify = |identity, options: &[&str]| {
        let mut args = vec![
            "verify",
            path(&before),
            "--signature",
            path(&before_sig),
            "--allowed-signers",
            path(&trust),
            "--identity",
            identity,
        ];
        args.extend_from_slice(options);
        inventory(&args)
    };
    let comparison = || {
        inventory(&[
            "compare",
            path(&before),
            path(&after),
            "--before-signature",
            path(&before_sig),
            "--after-signature",
            path(&after_sig),
            "--allowed-signers",
            path(&trust),
            "--identity",
            "ci@example.org",
        ])
    };
    let verified: Value = serde_json::from_str(&successful(verify("ci@example.org", &[]))).unwrap();
    assert_eq!(verified["verified"], true);
    assert_eq!(verify("someone-else@example.org", &[]).exit_code, 1);

    let revoked = at("revoked keys");
    std::fs::write(&revoked, &public_key).unwrap();
    let rejected = verify("ci@example.org", &["--revoked-keys", path(&revoked)]);
    assert_eq!(rejected.exit_code, 1);
    assert!(rejected.stdout.is_empty());

    if std::env::var_os("XFETCH_TEST_SSH_AGENT").is_some() {
        let output = Command::new("ssh-add").arg(&key).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let agent_signature = successful(inventory(&[
            "sign",
            path(&before),
            "--key",
            path(&at("test key.pub")),
        ]));
        std::fs::write(&before_sig, agent_signature).unwrap();
        successful(verify("ci@example.org", &[]));
    }

    let changes: Value = serde_json::from_str(&successful(comparison())).unwrap();
    assert_eq!(
        changes["differences"],
        json!([
            {"field": "memory_total_bytes", "status": "changed", "before": 4096, "after": 8192}
        ])
    );

    // Reformatting leaves the JSON values unchanged, but changes the signed bytes.
    std::fs::write(&after, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    let rejected = comparison();
    assert_eq!(rejected.exit_code, 1);
    assert!(rejected.stdout.is_empty());

    let mut asset_report: Value = serde_json::from_str(&successful(inventory(&[
        "collect",
        "--asset-id",
        "fleet-01",
    ])))
    .unwrap();
    let save_asset = |asset: &Value, report: &Path, signature: &Path| {
        write_report(report, asset);
        let sig = successful(inventory(&["sign", path(report), "--key", path(&key)]));
        std::fs::write(signature, sig).unwrap();
    };
    save_asset(&asset_report, &before, &before_sig);
    successful(verify(
        "ci@example.org",
        &["--asset-id", "fleet-01", "--max-age-secs", "3600"],
    ));
    assert!(
        verify("ci@example.org", &["--asset-id", "fleet-02"])
            .stderr
            .contains("expected asset")
    );

    let time = asset_report["collected_at_unix_secs"].as_u64().unwrap();
    save_asset(&asset_report, &after, &after_sig);
    let same_asset: Value = serde_json::from_str(&successful(comparison())).unwrap();
    assert_eq!(same_asset["asset_id"], "fleet-01");
    asset_report["asset_id"] = json!("fleet-02");
    save_asset(&asset_report, &after, &after_sig);
    assert!(comparison().stderr.contains("same asset"));
    asset_report["asset_id"] = json!("fleet-01");
    asset_report["collected_at_unix_secs"] = json!(time - 60);
    save_asset(&asset_report, &after, &after_sig);
    assert!(comparison().stderr.contains("newer than"));

    for (timestamp, reason) in [(time - 7200, "maximum age"), (time + 7200, "future")] {
        asset_report["collected_at_unix_secs"] = json!(timestamp);
        save_asset(&asset_report, &before, &before_sig);
        let rejected = verify(
            "ci@example.org",
            &["--asset-id", "fleet-01", "--max-age-secs", "3600"],
        );
        assert_eq!(rejected.exit_code, 1);
        assert!(rejected.stderr.contains(reason), "{}", rejected.stderr);
    }

    std::fs::write(&before, vec![b' '; 16 * 1024 + 1]).unwrap();
    let oversized = verify("ci@example.org", &[]);
    assert_eq!(oversized.exit_code, 1);
    assert!(oversized.stderr.contains("exceeds 16384 bytes"));
}

fn write_report(path: &Path, report: &Value) {
    std::fs::write(path, serde_json::to_vec(report).unwrap()).unwrap();
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn collects_and_validates_asset_reports() {
    let report: Value = serde_json::from_str(&successful(inventory(&[
        "collect",
        "--asset-id",
        "fleet-01",
    ])))
    .unwrap();
    let schema: Value =
        serde_json::from_str(&successful(inventory(&["schema", "--version", "2"]))).unwrap();
    assert_eq!(report["schema_version"], 2);
    assert_eq!(report["asset_id"], "fleet-01");
    assert!(report["collected_at_unix_secs"].as_u64().unwrap() > 0);
    assert!(
        report
            .as_object()
            .unwrap()
            .keys()
            .eq(schema["properties"].as_object().unwrap().keys())
    );
    assert_eq!(
        inventory(&["collect", "--asset-id", "invalid asset"]).exit_code,
        1
    );
}
