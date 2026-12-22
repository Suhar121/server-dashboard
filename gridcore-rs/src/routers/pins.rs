//! Pinned apps: which systemd services are pinned, and their automation.

use crate::error::AppError;
use crate::middleware::auth::AuthUser;
use crate::routers::services::valid_unit_name;
use crate::services::app_automation::{all_pins, parse_time, unit_states, UnitState};
use crate::state::AppState;
use axum::{
    extract::{Path, State},
    routing::{get, put},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/services/pins", get(list_pins).post(add_pin))
        .route("/services/pins/:id", put(update_pin).delete(remove_pin))
}

async fn list_pins(State(state): State<AppState>, auth: AuthUser) -> Result<Json<Value>, AppError> {
    auth.require_role("viewer")?;
    let pins = all_pins(&state.db).await?;

    let mut states: HashMap<i64, UnitState> = HashMap::new();
    let mut errors: HashMap<&str, String> = HashMap::new();
    for scope in ["system", "user"] {
        let group: Vec<_> = pins.iter().filter(|p| p.scope == scope).collect();
        let names: Vec<&str> = group.iter().map(|p| p.unit.as_str()).collect();
        let result = if cfg!(target_os = "linux") {
            unit_states(&names, scope == "user").await
        } else {
            Err("Services are read from systemd, which is only available on Linux".to_string())
        };
        match result {
            Ok(list) => states.extend(group.iter().map(|p| p.id).zip(list)),
            Err(e) => {
                errors.insert(scope, e);
            }
        }
    }

    let now = chrono::Local::now();
    Ok(Json(json!({
        "server_time": now.format("%H:%M").to_string(),
        "utc_offset": now.format("%:z").to_string(),
        "pins": pins.iter().map(|p| {
            let s = states.get(&p.id).cloned().unwrap_or_default();
            json!({
                "id": p.id,
                "unit": p.unit,
                "scope": p.scope,
                "description": s.description,
                "load": s.load,
                "active": s.active,
                "sub": s.sub,
                "file_state": s.file_state,
                "error": errors.get(p.scope.as_str()),
                "auto_restart": p.auto_restart,
                "start_time": p.start_time,
                "stop_time": p.stop_time,
                "days": p.days,
                "gave_up": p.gave_up,
                "last_event": p.last_event,
                "last_event_at": p.last_event_at.map(|t| t * 1000),
            })
        }).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
struct NewPin {
    name: String,
    scope: Option<String>,
}

async fn add_pin(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(body): Json<NewPin>,
) -> Result<Json<Value>, AppError> {
    auth.require_role("admin")?;
    if !valid_unit_name(&body.name) || !body.name.ends_with(".service") {
        return Err(AppError::BadRequest("Only services can be pinned".into()));
    }
    let scope = if body.scope.as_deref() == Some("user") { "user" } else { "system" };
    sqlx::query("INSERT OR IGNORE INTO pinned_units (unit, scope) VALUES (?, ?)")
        .bind(&body.name)
        .bind(scope)
        .execute(&state.db)
        .await?;
    audit(&state, &auth, format!("Pinned {} ({scope})", body.name)).await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct Automation {
    auto_restart: bool,
    start_time: Option<String>,
    stop_time: Option<String>,
    days: i64,
}

impl Automation {
    fn check(&self) -> Result<(), &'static str> {
        for t in [&self.start_time, &self.stop_time].into_iter().flatten() {
            parse_time(t).ok_or("Times must look like 08:30")?;
        }
        if !(0..=127).contains(&self.days) {
            return Err("Invalid days");
        }
        let scheduled = self.start_time.is_some() || self.stop_time.is_some();
        if scheduled && self.days == 0 {
            return Err("Pick at least one day");
        }
        if scheduled && self.start_time == self.stop_time {
            return Err("Start and stop times must be different");
        }
        Ok(())
    }
}

async fn update_pin(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<i64>,
    Json(body): Json<Automation>,
) -> Result<Json<Value>, AppError> {
    auth.require_role("admin")?;
    body.check().map_err(|e| AppError::BadRequest(e.into()))?;
    let unit: Option<String> = sqlx::query_scalar(
        "UPDATE pinned_units SET auto_restart = ?, start_time = ?, stop_time = ?, days = ?, gave_up = 0 WHERE id = ? RETURNING unit",
    )
    .bind(body.auto_restart)
    .bind(&body.start_time)
    .bind(&body.stop_time)
    .bind(body.days)
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let unit = unit.ok_or_else(|| AppError::NotFound("That app is no longer pinned".into()))?;
    audit(
        &state,
        &auth,
        format!(
            "Automation for {unit}: start {}, stop {}, restart after a crash {}",
            body.start_time.as_deref().unwrap_or("off"),
            body.stop_time.as_deref().unwrap_or("off"),
            if body.auto_restart { "on" } else { "off" },
        ),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

async fn remove_pin(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> Result<Json<Value>, AppError> {
    auth.require_role("admin")?;
    let unit: Option<String> = sqlx::query_scalar("DELETE FROM pinned_units WHERE id = ? RETURNING unit")
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
    if let Some(unit) = unit {
        audit(&state, &auth, format!("Unpinned {unit}")).await;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn audit(state: &AppState, auth: &AuthUser, details: String) {
    let _ = sqlx::query(
        "INSERT INTO audit_logs (timestamp, username, role, action, details, status) VALUES (?, ?, ?, 'service_pin', ?, 'success')",
    )
    .bind(chrono::Utc::now().timestamp())
    .bind(&auth.username)
    .bind(&auth.role)
    .bind(details)
    .execute(&state.db)
    .await;
}

#[cfg(test)]
mod tests {
    use super::Automation;

    fn check(start: Option<&str>, stop: Option<&str>, days: i64) -> bool {
        Automation {
            auto_restart: false,
            start_time: start.map(Into::into),
            stop_time: stop.map(Into::into),
            days,
        }
        .check()
        .is_ok()
    }

    #[test]
    fn validates_schedules() {
        assert!(check(Some("08:00"), Some("23:00"), 31));
        assert!(check(Some("08:00"), None, 1));
        assert!(check(None, None, 0));
        assert!(!check(Some("08:00"), None, 0));
        assert!(!check(Some("08:00"), Some("08:00"), 1));
        assert!(!check(Some("25:00"), None, 1));
        assert!(!check(None, None, 128));
    }
}
