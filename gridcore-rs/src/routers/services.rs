//! Services: systemd units (services, targets, sockets, timers, paths) for the
//! system manager or the current user's manager.
//!
//! The list merges `systemctl list-units --all` (what is loaded and whether it
//! runs) with `systemctl list-unit-files` (whether it is enabled), so units
//! that are installed but not loaded still show up, as in `systemctl`.

use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::state::AppState;
use axum::{extract::Query, routing::get, Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::process::Command;

pub fn router() -> Router<AppState> {
    Router::new().route("/services/units", get(list_units))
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

#[cfg(test)]
mod tests {
    use super::merge_units;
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
