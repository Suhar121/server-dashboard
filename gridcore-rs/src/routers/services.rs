//! Services: systemd units (services, targets, sockets, timers, paths) for the
//! system manager or the current user's manager.
//!
//! The list merges `systemctl list-units --all` (what is loaded and whether it
//! runs) with `systemctl list-unit-files` (whether it is enabled), so units
//! that are installed but not loaded still show up, as in `systemctl`.

use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::state::AppState;
use axum::{
    extract::{Query, State},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::process::Command;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/services/units", get(list_units))
        .route("/services/unit", get(unit_detail))
        .route("/services/unit/logs", get(unit_logs))
        .route("/services/unit/action", post(unit_action))
}

#[derive(Deserialize)]
struct UnitsQuery {
    #[serde(rename = "type")]
    unit_type: Option<String>,
    scope: Option<String>,
}

const UNIT_TYPES: [&str; 5] = ["service", "target", "socket", "timer", "path"];

async fn list_units(
    auth: AuthUser,
    Query(q): Query<UnitsQuery>,
) -> Result<Json<Value>, AppError> {
    auth.require_role("viewer")?;

    let unit_type = q.unit_type.unwrap_or_else(|| "service".to_string());
    if !UNIT_TYPES.contains(&unit_type.as_str()) {
        return Err(AppError::BadRequest(format!("Unknown unit type: {unit_type}")));
    }
    let user = q.scope.as_deref() == Some("user");

    if !cfg!(target_os = "linux") {
        return Ok(Json(json!({
            "available": false,
            "reason": "Services are read from systemd, which is only available on Linux",
            "units": [],
        })));
    }

    let type_arg = format!("--type={unit_type}");
    let mut base: Vec<&str> = vec!["--no-pager", "--output=json"];
    if user {
        base.push("--user");
    }

    let mut units_args = base.clone();
    units_args.extend(["list-units", "--all", type_arg.as_str()]);
    let mut files_args = base.clone();
    files_args.extend(["list-unit-files", type_arg.as_str()]);

    let (loaded, files) = tokio::join!(systemctl_json(&units_args), systemctl_json(&files_args));
    let loaded = match loaded {
        Ok(v) => v,
        Err(reason) => {
            return Ok(Json(json!({ "available": false, "reason": reason, "units": [] })));
        }
    };
    // Unit files are optional: without them the list still works, just
    // without enabled/disabled.
    let files = files.unwrap_or(Value::Array(vec![]));

    Ok(Json(json!({
        "available": true,
        "units": merge_units(&loaded, &files, &unit_type),
    })))
}

async fn systemctl_json(args: &[&str]) -> Result<Value, String> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .await
        .map_err(|e| format!("Could not run systemctl: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err.is_empty() { "systemctl failed".to_string() } else { err });
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| "This systemd version can't output JSON (needs systemd 246 or newer)".to_string())
}

fn field(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or("").trim().to_string()
}

fn merge_units(loaded: &Value, files: &Value, unit_type: &str) -> Vec<Value> {
    let suffix = format!(".{unit_type}");
    // name without the type suffix -> unit
    let mut units: BTreeMap<String, Value> = BTreeMap::new();

    for u in loaded.as_array().into_iter().flatten() {
        let full = field(u, "unit");
        if !full.ends_with(&suffix) {
            continue;
        }
        let load = field(u, "load");
        units.insert(
            full.trim_end_matches(&suffix).to_string(),
            json!({
                "unit": full,
                "name": full.trim_end_matches(&suffix),
                "description": field(u, "description"),
                "load": load,
                "active": field(u, "active"),
                "sub": field(u, "sub"),
                "file_state": if load == "masked" { "masked" } else { "" },
            }),
        );
    }

    for f in files.as_array().into_iter().flatten() {
        let path = field(f, "unit_file");
        let full = path.rsplit('/').next().unwrap_or(&path).to_string();
        if !full.ends_with(&suffix) {
            continue;
        }
        let name = full.trim_end_matches(&suffix).to_string();
        let state = field(f, "state");
        let entry = units.entry(name.clone()).or_insert_with(|| {
            json!({
                "unit": full,
                "name": name,
                "description": "",
                "load": "",
                "active": "inactive",
                "sub": "dead",
                "file_state": "",
            })
        });
        entry["file_state"] = Value::String(state);
    }

    units.into_values().collect()
}

// ---------------------------------------------------------------------------
// One unit: details, actions, logs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct UnitQuery {
    name: String,
    scope: Option<String>,
    lines: Option<u32>,
    after: Option<String>,
}

/// Unit names are passed to systemctl/journalctl as arguments. Only allow the
/// characters systemd itself allows, and never a leading `-`, so a name can't
/// be read as an option.
fn valid_unit_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && name.contains('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | ':' | '-' | '\\'))
}

fn is_user_scope(scope: &Option<String>) -> bool {
    scope.as_deref() == Some("user")
}

fn linux_only() -> Option<Json<Value>> {
    if cfg!(target_os = "linux") {
        None
    } else {
        Some(Json(json!({
            "available": false,
            "reason": "Services are read from systemd, which is only available on Linux",
        })))
    }
}

const SHOW_PROPERTIES: &str = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,\
UnitFilePreset,FragmentPath,SourcePath,ActiveEnterTimestamp,InactiveEnterTimestamp,\
StateChangeTimestamp,MainPID,MemoryCurrent,CPUUsageNSec,TasksCurrent,CanStart,CanStop,\
CanReload,Requires,Requisite,Wants,BindsTo,PartOf,RequiredBy,WantedBy,ConsistsOf,Conflicts,\
Before,After,Triggers,TriggeredBy,Documentation";

async fn unit_detail(auth: AuthUser, Query(q): Query<UnitQuery>) -> Result<Json<Value>, AppError> {
    auth.require_role("viewer")?;
    if !valid_unit_name(&q.name) {
        return Err(AppError::BadRequest("Invalid unit name".into()));
    }
    if let Some(resp) = linux_only() {
        return Ok(resp);
    }

    let mut args = vec!["--no-pager", "show", "--timestamp=unix"];
    if is_user_scope(&q.scope) {
        args.insert(0, "--user");
    }
    let props = format!("--property={SHOW_PROPERTIES}");
    args.push(&props);
    args.push(&q.name);

    let output = Command::new("systemctl")
        .args(&args)
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("Could not run systemctl: {e}")))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Ok(Json(json!({ "available": false, "reason": err })));
    }

    Ok(Json(json!({
        "available": true,
        "unit": parse_show(&String::from_utf8_lossy(&output.stdout)),
    })))
}

/// `systemctl show` prints `Key=value` lines. Relationship properties are
/// space-separated unit lists; timestamps (with --timestamp=unix) look like
/// `@1765451520`; numbers that systemd doesn't track are `[not set]` or the
/// maximum u64.
fn parse_show(text: &str) -> Value {
    const LISTS: [&str; 14] = [
        "Requires", "Requisite", "Wants", "BindsTo", "PartOf", "RequiredBy", "WantedBy",
        "ConsistsOf", "Conflicts", "Before", "After", "Triggers", "TriggeredBy", "Documentation",
    ];
    let mut out = serde_json::Map::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let value = value.trim();
        let parsed = if LISTS.contains(&key) {
            Value::Array(value.split_whitespace().map(|v| Value::String(v.to_string())).collect())
        } else if key.ends_with("Timestamp") {
            value
                .strip_prefix('@')
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|v| *v > 0)
                .map(|secs| json!(secs * 1000))
                .unwrap_or(Value::Null)
        } else if matches!(key, "MainPID" | "MemoryCurrent" | "CPUUsageNSec" | "TasksCurrent") {
            value
                .parse::<u64>()
                .ok()
                .filter(|v| *v != u64::MAX && !(key == "MainPID" && *v == 0))
                .map(|v| json!(v))
                .unwrap_or(Value::Null)
        } else if matches!(key, "CanStart" | "CanStop" | "CanReload") {
            Value::Bool(value == "yes")
        } else {
            Value::String(value.to_string())
        };
        out.insert(key.to_string(), parsed);
    }
    Value::Object(out)
}

#[derive(Deserialize)]
struct ActionBody {
    name: String,
    scope: Option<String>,
    action: String,
}

async fn unit_action(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<ActionBody>,
) -> Result<Json<Value>, AppError> {
    auth.require_role("admin")?;
    if !valid_unit_name(&body.name) {
        return Err(AppError::BadRequest("Invalid unit name".into()));
    }
    let verb = match body.action.as_str() {
        a @ ("start" | "stop" | "restart" | "reload" | "enable" | "disable" | "mask" | "unmask") => a,
        other => return Err(AppError::BadRequest(format!("Unknown action: {other}"))),
    };
    if let Some(resp) = linux_only() {
        return Ok(resp);
    }

    // --no-ask-password: fail fast with a message instead of hanging on a
    // polkit prompt nobody can answer when GridCore isn't running as root.
    let mut args = vec!["--no-ask-password", verb, body.name.as_str()];
    if is_user_scope(&body.scope) {
        args.insert(0, "--user");
    }
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        Command::new("systemctl").args(&args).output(),
    )
    .await
    .map_err(|_| AppError::Internal(format!("systemctl {verb} timed out after 90 seconds")))?
    .map_err(|e| AppError::Internal(format!("Could not run systemctl: {e}")))?;

    let ok = output.status.success();
    let message = String::from_utf8_lossy(&output.stderr).trim().to_string();

    let _ = sqlx::query(
        "INSERT INTO audit_logs (timestamp, username, role, action, details, status) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(chrono::Utc::now().timestamp())
    .bind(&auth.username)
    .bind(&auth.role)
    .bind("service_action")
    .bind(format!("systemctl {} {}{}", verb, body.name, if is_user_scope(&body.scope) { " (user)" } else { "" }))
    .bind(if ok { "success" } else { "failed" })
    .execute(&state.db)
    .await;

    if !ok {
        let reason = if message.contains("Interactive authentication required")
            || message.contains("Access denied")
        {
            format!("Permission denied: GridCore needs to run as root (or have a polkit rule) to {verb} system units")
        } else if message.is_empty() {
            format!("systemctl {verb} failed")
        } else {
            message
        };
        return Err(AppError::BadRequest(reason));
    }
    Ok(Json(json!({ "ok": true, "message": message })))
}

async fn unit_logs(auth: AuthUser, Query(q): Query<UnitQuery>) -> Result<Json<Value>, AppError> {
    auth.require_role("operator")?;
    if !valid_unit_name(&q.name) {
        return Err(AppError::BadRequest("Invalid unit name".into()));
    }
    if let Some(resp) = linux_only() {
        return Ok(resp);
    }

    let lines = q.lines.unwrap_or(200).clamp(1, 5000).to_string();
    let unit_flag = if is_user_scope(&q.scope) { "--user-unit" } else { "--unit" };
    let unit_arg = format!("{unit_flag}={}", q.name);
    let mut args = vec!["--no-pager", "-q", "-o", "json", unit_arg.as_str()];
    let after_arg;
    if let Some(cursor) = q.after.as_deref().filter(|c| !c.is_empty()) {
        // Follow mode: only entries newer than the last one the page has.
        after_arg = format!("--after-cursor={cursor}");
        args.push(&after_arg);
    } else {
        args.extend(["-n", lines.as_str()]);
    }

    let output = Command::new("journalctl")
        .args(&args)
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("Could not run journalctl: {e}")))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Ok(Json(json!({ "available": false, "reason": err, "entries": [] })));
    }

    let entries: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|e| {
            let message = match &e["MESSAGE"] {
                Value::String(s) => s.clone(),
                // Messages with invalid UTF-8 come as byte arrays.
                Value::Array(bytes) => String::from_utf8_lossy(
                    &bytes.iter().filter_map(|b| b.as_u64().map(|b| b as u8)).collect::<Vec<u8>>(),
                )
                .into_owned(),
                _ => return None,
            };
            let micros: u64 = e["__REALTIME_TIMESTAMP"].as_str()?.parse().ok()?;
            Some(json!({
                "cursor": e["__CURSOR"],
                "time": micros / 1000,
                "priority": e["PRIORITY"].as_str().and_then(|p| p.parse::<u8>().ok()).unwrap_or(6),
                "source": e["SYSLOG_IDENTIFIER"].as_str().or(e["_COMM"].as_str()).unwrap_or(""),
                "pid": e["_PID"].as_str().unwrap_or(""),
                "message": message,
            }))
        })
        .collect();

    Ok(Json(json!({ "available": true, "entries": entries })))
}

#[cfg(test)]
mod tests {
    use super::{merge_units, parse_show, valid_unit_name};

    #[test]
    fn unit_names() {
        assert!(valid_unit_name("apparmor.service"));
        assert!(valid_unit_name("getty@tty1.service"));
        assert!(valid_unit_name("dev-disk-by\\x2duuid.device"));
        assert!(!valid_unit_name("--help.service"));
        assert!(!valid_unit_name("a.service; rm -rf /"));
        assert!(!valid_unit_name("noextension"));
    }

    #[test]
    fn parses_systemctl_show() {
        let text = "Id=apparmor.service\nDescription=Load AppArmor profiles\nActiveState=active\n\
ActiveEnterTimestamp=@1765451520\nInactiveEnterTimestamp=\nMainPID=0\nMemoryCurrent=18446744073709551615\n\
TasksCurrent=3\nCanReload=yes\nWantedBy=sysinit.target\nAfter=local-fs.target systemd-journald.socket\n";
        let u = parse_show(text);
        assert_eq!(u["Description"], "Load AppArmor profiles");
        assert_eq!(u["ActiveEnterTimestamp"], 1765451520000u64);
        assert!(u["InactiveEnterTimestamp"].is_null());
        assert!(u["MainPID"].is_null());
        assert!(u["MemoryCurrent"].is_null());
        assert_eq!(u["TasksCurrent"], 3);
        assert_eq!(u["CanReload"], true);
        assert_eq!(u["WantedBy"], serde_json::json!(["sysinit.target"]));
        assert_eq!(u["After"].as_array().unwrap().len(), 2);
    }
    use serde_json::json;

    #[test]
    fn merges_loaded_units_and_unit_files() {
        let loaded = json!([
            { "unit": "apparmor.service", "load": "loaded", "active": "active", "sub": "exited", "description": "Load AppArmor profiles" },
            { "unit": "apport.service", "load": "loaded", "active": "active", "sub": "running", "description": "automatic crash report generation" },
            { "unit": "ssh.socket", "load": "loaded", "active": "active", "sub": "listening", "description": "ignored: other type" }
        ]);
        let files = json!([
            { "unit_file": "apparmor.service", "state": "enabled" },
            { "unit_file": "apport.service", "state": "enabled" },
            { "unit_file": "/usr/lib/systemd/system/apt-news.service", "state": "static" }
        ]);

        let units = merge_units(&loaded, &files, "service");
        let names: Vec<&str> = units.iter().map(|u| u["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["apparmor", "apport", "apt-news"]);

        assert_eq!(units[1]["sub"], "running");
        assert_eq!(units[1]["file_state"], "enabled");
        // installed but never loaded: no description, not running, static
        assert_eq!(units[2]["description"], "");
        assert_eq!(units[2]["active"], "inactive");
        assert_eq!(units[2]["file_state"], "static");
    }
}
