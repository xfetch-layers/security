use std::fmt::Write;
use std::fs::{self, Metadata};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::platform::PlatformDetails;
use crate::features::terminal::field;

#[derive(Serialize)]
pub(super) struct Report {
    path: String,
    name: Option<String>,
    extension: Option<String>,
    kind: &'static str,
    symlink: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    size_bytes: u64,
    readonly: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    modified: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accessed: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created: Option<Timestamp>,
    #[serde(flatten)]
    platform: PlatformDetails,
}

#[derive(Serialize)]
struct Timestamp {
    unix_secs: u64,
    nanos: u32,
}

pub(super) fn inspect(path: &Path) -> Result<Report, String> {
    let link_metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot read metadata for {}: {error}", path.display()))?;
    let symlink = link_metadata.file_type().is_symlink();
    let target = if symlink {
        fs::read_link(path).ok()
    } else {
        None
    };
    let metadata = if symlink {
        fs::metadata(path).unwrap_or(link_metadata)
    } else {
        link_metadata
    };

    let kind = if symlink {
        "symlink"
    } else if metadata.is_file() {
        "file"
    } else if metadata.is_dir() {
        "directory"
    } else {
        "other"
    };

    Ok(Report {
        path: path.display().to_string(),
        name: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()),
        extension: path
            .extension()
            .map(|extension| extension.to_string_lossy().into_owned()),
        kind,
        symlink,
        target: target.map(|target| target.display().to_string()),
        size_bytes: metadata.len(),
        readonly: metadata.permissions().readonly(),
        permissions: permissions(&metadata),
        modified: timestamp(metadata.modified()),
        accessed: timestamp(metadata.accessed()),
        created: timestamp(metadata.created()),
        platform: PlatformDetails::from_metadata(&metadata),
    })
}

#[cfg(unix)]
fn permissions(metadata: &Metadata) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    Some(format!("0o{:o}", metadata.mode() & 0o7777))
}

#[cfg(not(unix))]
fn permissions(_metadata: &Metadata) -> Option<String> {
    None
}

fn timestamp(time: std::io::Result<SystemTime>) -> Option<Timestamp> {
    time.ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| Timestamp {
            unix_secs: duration.as_secs(),
            nanos: duration.subsec_nanos(),
        })
}

pub(super) fn to_human(report: &Report) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "Path: {}", field(&report.path));
    if let Some(name) = &report.name {
        let _ = writeln!(output, "Name: {}", field(name));
    }
    if let Some(extension) = &report.extension {
        let _ = writeln!(output, "Extension: {}", field(extension));
    }
    let _ = writeln!(output, "Kind: {}", report.kind);
    if let Some(target) = &report.target {
        let _ = writeln!(output, "Target: {}", field(target));
    }
    let _ = writeln!(output, "Size: {} bytes", report.size_bytes);
    let _ = writeln!(
        output,
        "Read-only: {}",
        if report.readonly { "yes" } else { "no" }
    );
    if let Some(permissions) = &report.permissions {
        let _ = writeln!(output, "Permissions: {permissions}");
    }
    if let Some(modified) = &report.modified {
        let _ = writeln!(output, "Modified: {}", format_timestamp(modified));
    }
    if let Some(accessed) = &report.accessed {
        let _ = writeln!(output, "Accessed: {}", format_timestamp(accessed));
    }
    if let Some(created) = &report.created {
        let _ = writeln!(output, "Created: {}", format_timestamp(created));
    }
    report.platform.write_human(&mut output);
    output
}

fn format_timestamp(timestamp: &Timestamp) -> String {
    format!(
        "{}.{:09} (Unix seconds)",
        timestamp.unix_secs, timestamp.nanos
    )
}
