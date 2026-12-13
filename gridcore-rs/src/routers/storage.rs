//! Storage: block devices with their partitions, filesystems and usage, plus
//! recent storage-related log lines.
//!
//! On Linux the device tree comes from `lsblk` and the logs from `journalctl`.
//! Elsewhere (Windows during development) it falls back to the mounted
//! volumes sysinfo can see, and logs are reported as unavailable.

use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use axum::{routing::get, Json, Router};
use serde_json::{json, Value};
use tokio::process::Command;

use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/storage", get(get_storage))
        .route("/storage/logs", get(get_storage_logs))
}

async fn get_storage(auth: AuthUser) -> Result<Json<Value>, AppError> {
    auth.require_role("viewer")?;

    if cfg!(target_os = "linux") {
        match lsblk_devices().await {
            Ok(devices) => return Ok(Json(json!({ "source": "lsblk", "devices": devices }))),
            Err(e) => tracing::warn!("lsblk failed, falling back to mounted volumes: {}", e),
        }
    }

    Ok(Json(json!({ "source": "volumes", "devices": volume_devices() })))
}

// ---------------------------------------------------------------------------
// lsblk
// ---------------------------------------------------------------------------

const LSBLK_COLUMNS: &str =
    "NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,MODEL,SERIAL,PTTYPE,PARTTYPENAME,FSUSED,FSSIZE,LABEL";

async fn lsblk_devices() -> Result<Vec<Value>, String> {
    let output = Command::new("lsblk")
        .args(["-J", "-b", "-o", LSBLK_COLUMNS])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
    Ok(devices_from_lsblk(&parsed))
}

fn devices_from_lsblk(parsed: &Value) -> Vec<Value> {
    let roots = parsed["blockdevices"].as_array().cloned().unwrap_or_default();

    // Disks (and their partitions) come first. Logical volumes, encrypted
    // mappings and RAID arrays are listed on their own after them, the way
    // they are usually thought about, rather than buried under a partition.
    let mut devices = Vec::new();
    let mut stacked = Vec::new();
    for dev in &roots {
        if matches!(dev["type"].as_str(), Some("loop") | Some("rom")) {
            continue;
        }
        devices.push(build_device(dev, 0, &mut stacked));
    }
    // A logical volume spread over several partitions shows up once per parent.
    let mut seen = std::collections::HashSet::new();
    stacked.retain(|d| seen.insert(d["kname"].as_str().unwrap_or_default().to_string()));
    devices.extend(stacked);
    devices
}

fn build_device(dev: &Value, depth: usize, stacked: &mut Vec<Value>) -> Value {
    let mut children = Vec::new();
    if let Some(kids) = dev["children"].as_array() {
        for child in kids {
            if child["type"].as_str() == Some("part") && depth == 0 {
                children.push(build_device(child, depth + 1, stacked));
            } else {
                // Logical volumes, LUKS mappings, RAID arrays: listed at the
                // top level. Anything stacked on them in turn goes there too.
                let lifted = build_device(child, 0, stacked);
                stacked.push(lifted);
            }
        }
    }
    let mut out = describe(dev);
    out["children"] = Value::Array(children);
    out
}

fn num(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

fn describe(dev: &Value) -> Value {
    let name = text(&dev["name"]).unwrap_or_default();
    let kind = text(&dev["type"]).unwrap_or_default();
    let fstype = text(&dev["fstype"]);
    let pttype = text(&dev["pttype"]);
    let parttype = text(&dev["parttypename"]);
    let model = text(&dev["model"]);
    let serial = text(&dev["serial"]);
    let has_children = dev["children"].as_array().map_or(false, |c| !c.is_empty());

    let label = match kind.as_str() {
        "lvm" => lvm_display_name(&name),
        _ => name.clone(),
    };

    let type_label = match fstype.as_deref() {
        Some("LVM2_member") => "LVM2 physical volume".to_string(),
        Some("crypto_LUKS") => "Encrypted data (LUKS)".to_string(),
        Some("swap") => "Swap space".to_string(),
        Some(t) if t.starts_with("linux_raid") => "RAID member".to_string(),
        Some(fs) => {
            let efi = parttype.as_deref().map_or(false, |p| p.to_lowercase().contains("efi"));
            if efi {
                format!("{fs} filesystem (EFI system partition)")
            } else {
                format!("{fs} filesystem")
            }
        }
        None if has_children && kind == "disk" => match pttype.as_deref() {
            Some("gpt") => "GPT partitions".to_string(),
            Some("dos") => "MBR partitions".to_string(),
            _ => "Partitions".to_string(),
        },
        None if kind == "part" && parttype.as_deref().map_or(false, |p| p.contains("BIOS boot")) => {
            "BIOS boot partition".to_string()
        }
        None => "Unformatted".to_string(),
    };

    json!({
        "name": label,
        "kname": text(&dev["kname"]).unwrap_or_else(|| name.clone()),
        "kind": kind,
        "type": type_label,
        "model": model,
        "serial": serial,
        "label": text(&dev["label"]),
        "mountpoint": text(&dev["mountpoint"]),
        "size": num(&dev["size"]),
        "fs_size": num(&dev["fssize"]),
        "fs_used": num(&dev["fsused"]),
    })
}

/// lsblk shows LVM volumes by their device-mapper name, where `-` separates
/// the volume group from the volume and a literal `-` is doubled:
/// `ubuntu--vg-ubuntu--lv` is `ubuntu-vg/ubuntu-lv`.
fn lvm_display_name(dm: &str) -> String {
    let chars: Vec<char> = dm.chars().collect();
    for i in 0..chars.len() {
        if chars[i] == '-'
            && (i == 0 || chars[i - 1] != '-')
            && chars.get(i + 1) != Some(&'-')
        {
            let vg: String = chars[..i].iter().collect();
            let lv: String = chars[i + 1..].iter().collect();
            return format!("{}/{}", vg.replace("--", "-"), lv.replace("--", "-"));
        }
    }
    dm.replace("--", "-")
}

// ---------------------------------------------------------------------------
// Fallback: mounted volumes
// ---------------------------------------------------------------------------

fn volume_devices() -> Vec<Value> {
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks
        .list()
        .iter()
        .map(|d| {
            let total = d.total_space();
            let used = total.saturating_sub(d.available_space());
            let fs = d.file_system().to_string_lossy().to_string();
            let mount = d.mount_point().to_string_lossy().to_string();
            let name = d.name().to_string_lossy().to_string();
            json!({
                "name": if name.is_empty() { mount.clone() } else { name },
                "kname": mount,
                "kind": "volume",
                "type": if fs.is_empty() { "Volume".to_string() } else { format!("{fs} filesystem") },
                "model": Value::Null,
                "serial": Value::Null,
                "label": Value::Null,
                "mountpoint": mount,
                "size": total,
                "fs_size": total,
                "fs_used": used,
                "children": [],
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

async fn get_storage_logs(auth: AuthUser) -> Result<Json<Value>, AppError> {
    auth.require_role("operator")?;

    if !cfg!(target_os = "linux") {
        return Ok(Json(json!({
            "available": false,
            "reason": "Storage logs are read from the systemd journal, which is only available on Linux",
            "entries": [],
        })));
    }

    // Kernel messages plus the storage daemons, newest last.
    let output = Command::new("journalctl")
        .args([
            "--no-pager", "-o", "json", "-n", "2000", "-q",
            "_TRANSPORT=kernel", "+",
            "_SYSTEMD_UNIT=udisks2.service", "+",
            "_SYSTEMD_UNIT=smartmontools.service", "+",
            "_SYSTEMD_UNIT=smartd.service",
        ])
        .output()
        .await;

    let output = match output {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            return Ok(Json(json!({ "available": false, "reason": err, "entries": [] })));
        }
        Err(e) => {
            return Ok(Json(json!({ "available": false, "reason": e.to_string(), "entries": [] })));
        }
    };

    let storage_words = regex::Regex::new(
        r"(?i)\b(sd[a-z]+\d*|nvme\d+n\d+(p\d+)?|md\d+|dm-\d+)\b|EXT4-fs|XFS|BTRFS|I/O error|blk_update_request|ata\d+|SCSI|device-mapper|smart|fsck|mount",
    )
    .expect("valid regex");

    let mut entries: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|e| {
            let message = match &e["MESSAGE"] {
                Value::String(s) => s.clone(),
                _ => return None, // binary payloads
            };
            let is_kernel = e["_TRANSPORT"].as_str() == Some("kernel");
            if is_kernel && !storage_words.is_match(&message) {
                return None;
            }
            let micros: u64 = e["__REALTIME_TIMESTAMP"].as_str()?.parse().ok()?;
            let priority: u8 = e["PRIORITY"].as_str().and_then(|p| p.parse().ok()).unwrap_or(6);
            let source = if is_kernel {
                "kernel".to_string()
            } else {
                text(&e["SYSLOG_IDENTIFIER"]).unwrap_or_else(|| "storage".to_string())
            };
            Some(json!({
                "time": micros / 1000,
                "priority": priority,
                "source": source,
                "message": message,
            }))
        })
        .collect();

    entries.reverse();
    entries.truncate(100);

    Ok(Json(json!({ "available": true, "entries": entries })))
}

#[cfg(test)]
mod tests {
    use super::{devices_from_lsblk, lvm_display_name};
    use serde_json::json;

    #[test]
    fn lsblk_tree() {
        // Shaped like `lsblk -J -b` on a server with an NVMe data disk and an
        // SSD carrying EFI, /boot and an LVM physical volume.
        let sample = json!({ "blockdevices": [
            { "name": "loop0", "kname": "loop0", "type": "loop", "size": 1000 },
            { "name": "sda", "kname": "sda", "type": "disk", "size": 500107862016u64,
              "model": "Samsung SSD 860", "serial": "S3YANB0M328217M", "pttype": "gpt",
              "children": [
                { "name": "sda1", "kname": "sda1", "type": "part", "size": 1127219200u64, "fstype": "vfat",
                  "parttypename": "EFI System", "mountpoint": "/boot/efi", "fssize": "1124999168", "fsused": "6369280" },
                { "name": "sda2", "kname": "sda2", "type": "part", "size": 2147483648u64, "fstype": "ext4",
                  "parttypename": "Linux filesystem", "mountpoint": "/boot", "fssize": "2040373248", "fsused": "190000000" },
                { "name": "sda3", "kname": "sda3", "type": "part", "size": 496830054400u64, "fstype": "LVM2_member",
                  "parttypename": "Linux filesystem",
                  "children": [
                    { "name": "ubuntu--vg-ubuntu--lv", "kname": "dm-0", "type": "lvm", "size": 118111600640u64,
                      "fstype": "ext4", "mountpoint": "/", "fssize": "115123456000", "fsused": "62000000000" }
                  ] }
              ] },
            { "name": "nvme0n1", "kname": "nvme0n1", "type": "disk", "size": 2000398934016u64,
              "model": "WDC WDS200T2B0C-00PXH0", "serial": "20518D453006", "fstype": "ext4",
              "mountpoint": "/nvme2tb", "fssize": "1967317139456", "fsused": "1000000000000" }
        ]});

        let devices = devices_from_lsblk(&sample);
        let names: Vec<&str> = devices.iter().map(|d| d["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["sda", "nvme0n1", "ubuntu-vg/ubuntu-lv"]);

        let sda = &devices[0];
        assert_eq!(sda["type"], "GPT partitions");
        assert_eq!(sda["model"], "Samsung SSD 860");
        let parts: Vec<&str> = sda["children"].as_array().unwrap().iter()
            .map(|p| p["type"].as_str().unwrap()).collect();
        assert_eq!(parts, [
            "vfat filesystem (EFI system partition)",
            "ext4 filesystem",
            "LVM2 physical volume",
        ]);
        assert_eq!(sda["children"][0]["fs_used"], 6369280);

        assert_eq!(devices[1]["type"], "ext4 filesystem");
        assert_eq!(devices[1]["mountpoint"], "/nvme2tb");
        assert_eq!(devices[2]["mountpoint"], "/");
        assert_eq!(devices[2]["kind"], "lvm");
    }

    #[test]
    fn lvm_names() {
        assert_eq!(lvm_display_name("ubuntu--vg-ubuntu--lv"), "ubuntu-vg/ubuntu-lv");
        assert_eq!(lvm_display_name("vg0-root"), "vg0/root");
        assert_eq!(lvm_display_name("data"), "data");
    }
}
