//! Pinned apps: scheduled start/stop and restart after a crash.
//!
//! A background loop checks the pinned systemd services every few seconds.
//! systemd still runs the apps; this only calls `systemctl start` / `stop`.
//!
//! - Schedule times are in the server's local time. Runs that fall while
//!   GridCore is not running are skipped, not replayed later.
//! - A crash is a unit in systemd's `failed` state. A unit that was stopped
//!   from the dashboard or by its schedule is left alone, even if the app
//!   exits with an error code when stopped.

use crate::db::DbPool;
use chrono::{Datelike, Local, TimeZone, Timelike};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::process::Command;

const TICK: Duration = Duration::from_secs(5);
const MAX_RESTARTS: usize = 3;
const RESTART_WINDOW: Duration = Duration::from_secs(600);
/// How far back a late tick may look for scheduled runs, in minutes.
const MAX_CATCH_UP: i64 = 10;

#[derive(sqlx::FromRow, Clone, Debug)]
pub struct Pin {
    pub id: i64,
    pub unit: String,
    pub scope: String,
    pub auto_restart: bool,
    /// "HH:MM", server local time
    pub start_time: Option<String>,
    pub stop_time: Option<String>,
    /// Bit 0 = Monday … bit 6 = Sunday
    pub days: i64,
    /// When the unit was last stopped on purpose (unix seconds), 0 if it wasn't
    pub held_at: i64,
    pub gave_up: bool,
    pub last_event: Option<String>,
    pub last_event_at: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UnitState {
    pub description: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub file_state: String,
    /// Unix seconds, 0 if it never ran
    pub active_since: i64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Run {
    Start,
    Stop,
}

pub async fn all_pins(db: &DbPool) -> Result<Vec<Pin>, sqlx::Error> {
    sqlx::query_as::<_, Pin>("SELECT * FROM pinned_units ORDER BY unit, scope")
        .fetch_all(db)
        .await
}

/// Minutes since midnight for "HH:MM".
pub fn parse_time(s: &str) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    let two_digits = |p: &str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit());
    if !two_digits(h) || !two_digits(m) {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// What the schedule asks for at one minute of one weekday (0 = Monday).
/// When the stop time is earlier than the start time the app runs past
/// midnight, so the stop belongs to the day it was started.
fn due_at(pin: &Pin, weekday: u32, minute: u32) -> Option<Run> {
    let start = pin.start_time.as_deref().and_then(parse_time);
    let stop = pin.stop_time.as_deref().and_then(parse_time);
    let on = |day: u32| pin.days & (1 << day) != 0;

    if start == Some(minute) && on(weekday) {
        return Some(Run::Start);
    }
    if stop == Some(minute) {
        let overnight = matches!((start, stop), (Some(a), Some(b)) if b < a);
        let day = if overnight { (weekday + 6) % 7 } else { weekday };
        if on(day) {
            return Some(Run::Stop);
        }
    }
    None
}

/// The latest scheduled run in the epoch minutes `after < m <= until`.
fn due_between(pin: &Pin, after: i64, until: i64) -> Option<Run> {
    (after + 1..=until).rev().find_map(|m| {
        let t = Local.timestamp_opt(m * 60, 0).single()?;
        due_at(pin, t.weekday().num_days_from_monday(), t.hour() * 60 + t.minute())
    })
}

fn crashed(pin: &Pin, state: &UnitState) -> bool {
    let stopped_on_purpose = pin.held_at > 0 && pin.held_at >= state.active_since;
    pin.auto_restart && !pin.gave_up && state.active == "failed" && !stopped_on_purpose
}

/// Runs `systemctl <verb> <unit>` and returns its message, or a reason that
/// can be shown to the user.
pub async fn run_systemctl(verb: &str, unit: &str, user: bool) -> Result<String, String> {
    if !cfg!(target_os = "linux") {
        return Err("Services are managed by systemd, which is only available on Linux".into());
    }
    // --no-ask-password: fail fast with a message instead of hanging on a
    // polkit prompt nobody can answer when GridCore isn't running as root.
    let mut args = vec!["--no-ask-password", verb, unit];
    if user {
        args.insert(0, "--user");
    }
    let output = tokio::time::timeout(
        Duration::from_secs(90),
        Command::new("systemctl").args(&args).output(),
    )
    .await
    .map_err(|_| format!("systemctl {verb} timed out after 90 seconds"))?
    .map_err(|e| format!("Could not run systemctl: {e}"))?;

    let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        return Ok(message);
    }
    Err(if message.contains("Interactive authentication required") || message.contains("Access denied") {
        format!("Permission denied: GridCore needs to run as root (or have a polkit rule) to {verb} system units")
    } else if message.is_empty() {
        format!("systemctl {verb} failed")
    } else {
        message
    })
}

/// Current state of several units of one manager, in the order given.
pub async fn unit_states(units: &[&str], user: bool) -> Result<Vec<UnitState>, String> {
    if units.is_empty() {
        return Ok(vec![]);
    }
    let mut args = vec![
        "--no-pager",
        "show",
        "--timestamp=unix",
        "--property=Description,LoadState,ActiveState,SubState,UnitFileState,ActiveEnterTimestamp",
    ];
    if user {
        args.insert(0, "--user");
    }
    args.extend(units);
    let output = Command::new("systemctl")
        .args(&args)
        .output()
        .await
        .map_err(|e| format!("Could not run systemctl: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if err.is_empty() { "systemctl failed".into() } else { err });
    }
    let states = parse_states(&String::from_utf8_lossy(&output.stdout));
    if states.len() != units.len() {
        return Err("Unexpected output from systemctl".into());
    }
    Ok(states)
}

/// `systemctl show a b` prints one `Key=value` block per unit, separated by
/// blank lines.
fn parse_states(text: &str) -> Vec<UnitState> {
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            let mut s = UnitState::default();
            for (key, value) in block.lines().filter_map(|l| l.split_once('=')) {
                let text = value.trim().to_string();
                match key {
                    "Description" => s.description = text,
                    "LoadState" => s.load = text,
                    "ActiveState" => s.active = text,
                    "SubState" => s.sub = text,
                    "UnitFileState" => s.file_state = text,
                    "ActiveEnterTimestamp" => {
                        s.active_since = text.trim_start_matches('@').parse().unwrap_or(0)
                    }
                    _ => {}
                }
            }
            s
        })
        .collect()
}

/// Remember that a unit was stopped on purpose, before stopping it, so the
/// loop never mistakes the stop for a crash. Returns the old value so a
/// failed stop can be undone with `set_held`.
pub async fn hold(db: &DbPool, unit: &str, scope: &str) -> i64 {
    let previous = sqlx::query_scalar("SELECT held_at FROM pinned_units WHERE unit = ? AND scope = ?")
        .bind(unit)
        .bind(scope)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
    set_held(db, unit, scope, chrono::Utc::now().timestamp()).await;
    previous
}

pub async fn set_held(db: &DbPool, unit: &str, scope: &str, held_at: i64) {
    let _ = sqlx::query("UPDATE pinned_units SET held_at = ? WHERE unit = ? AND scope = ?")
        .bind(held_at)
        .bind(unit)
        .bind(scope)
        .execute(db)
        .await;
}

/// The unit was started on purpose: watch it again.
pub async fn release(db: &DbPool, unit: &str, scope: &str) {
    let _ = sqlx::query("UPDATE pinned_units SET held_at = 0, gave_up = 0 WHERE unit = ? AND scope = ?")
        .bind(unit)
        .bind(scope)
        .execute(db)
        .await;
}

async fn record(db: &DbPool, pin: &Pin, event: &str, ok: bool) {
    let now = chrono::Utc::now().timestamp();
    let _ = sqlx::query("UPDATE pinned_units SET last_event = ?, last_event_at = ? WHERE id = ?")
        .bind(event)
        .bind(now)
        .bind(pin.id)
        .execute(db)
        .await;
    let _ = sqlx::query(
        "INSERT INTO audit_logs (timestamp, username, role, action, details, status) VALUES (?, 'automation', 'system', 'service_automation', ?, ?)",
    )
    .bind(now)
    .bind(format!("{}: {event}", pin.unit))
    .bind(if ok { "success" } else { "failed" })
    .execute(db)
    .await;
}

async fn start_unit(pin: &Pin) -> Result<String, String> {
    let user = pin.scope == "user";
    // Clears systemd's own "start request repeated too quickly" limit, which
    // would otherwise refuse the start. Fine if there is nothing to reset.
    let _ = run_systemctl("reset-failed", &pin.unit, user).await;
    run_systemctl("start", &pin.unit, user).await
}

async fn run_scheduled(db: &DbPool, pin: &Pin, run: Run) {
    let result = match run {
        Run::Start => {
            release(db, &pin.unit, &pin.scope).await;
            start_unit(pin).await
        }
        Run::Stop => {
            let previous = hold(db, &pin.unit, &pin.scope).await;
            let result = run_systemctl("stop", &pin.unit, pin.scope == "user").await;
            if result.is_err() {
                set_held(db, &pin.unit, &pin.scope, previous).await;
            }
            result
        }
    };
    let (did, verb) = match run {
        Run::Start => ("Started", "start"),
        Run::Stop => ("Stopped", "stop"),
    };
    match result {
        Ok(_) => record(db, pin, &format!("{did} on schedule"), true).await,
        Err(e) => record(db, pin, &format!("Scheduled {verb} failed: {e}"), false).await,
    }
}

#[derive(Default)]
struct Tries {
    at: Vec<Instant>,
    gave_up: bool,
}

impl Tries {
    /// Counts a restart, or returns false when there were too many lately.
    fn allow(&mut self, now: Instant) -> bool {
        self.at.retain(|t| now.duration_since(*t) < RESTART_WINDOW);
        if self.at.len() >= MAX_RESTARTS {
            self.gave_up = true;
            return false;
        }
        self.at.push(now);
        true
    }
}

async fn restart_crashed(db: &DbPool, pin: &Pin) {
    match start_unit(pin).await {
        Ok(_) => record(db, pin, "Restarted after a crash", true).await,
        Err(e) => record(db, pin, &format!("Restart after a crash failed: {e}"), false).await,
    }
}

pub fn start_automation(db: DbPool) {
    if !cfg!(target_os = "linux") {
        return;
    }
    tokio::spawn(async move {
        let mut last_minute = chrono::Utc::now().timestamp() / 60;
        let mut tries: HashMap<i64, Tries> = HashMap::new();
        loop {
            tokio::time::sleep(TICK).await;
            let pins = match all_pins(&db).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!("Failed to read pinned apps: {e}");
                    continue;
                }
            };
            let minute = chrono::Utc::now().timestamp() / 60;
            let after = last_minute.max(minute - MAX_CATCH_UP);
            last_minute = last_minute.max(minute);

            let due: Vec<(&Pin, Run)> = pins
                .iter()
                .filter_map(|p| due_between(p, after, minute).map(|run| (p, run)))
                .collect();

            let mut restarts = vec![];
            for user in [false, true] {
                let watched: Vec<&Pin> = pins
                    .iter()
                    .filter(|p| p.auto_restart && (p.scope == "user") == user)
                    .filter(|p| !due.iter().any(|(d, _)| d.id == p.id))
                    .collect();
                let names: Vec<&str> = watched.iter().map(|p| p.unit.as_str()).collect();
                let states = match unit_states(&names, user).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!("Can't read pinned app states: {e}");
                        continue;
                    }
                };
                for (pin, state) in watched.into_iter().zip(states) {
                    let t = tries.entry(pin.id).or_default();
                    if t.gave_up && !pin.gave_up {
                        *t = Tries::default(); // someone started it or changed its settings
                    }
                    if pin.gave_up && state.active == "active" {
                        // Started outside the dashboard: watch it again.
                        release(&db, &pin.unit, &pin.scope).await;
                    } else if crashed(pin, &state) {
                        if t.allow(Instant::now()) {
                            restarts.push(pin);
                        } else {
                            let _ = sqlx::query("UPDATE pinned_units SET gave_up = 1 WHERE id = ?")
                                .bind(pin.id)
                                .execute(&db)
                                .await;
                            let last = pin.last_event.as_deref().unwrap_or("Crashed");
                            record(&db, pin, &format!("{last}. Gave up after {MAX_RESTARTS} restarts in 10 minutes"), false).await;
                        }
                    }
                }
            }

            futures_util::future::join(
                futures_util::future::join_all(due.iter().map(|(p, run)| run_scheduled(&db, p, *run))),
                futures_util::future::join_all(restarts.iter().map(|p| restart_crashed(&db, p))),
            )
            .await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(start: Option<&str>, stop: Option<&str>, days: i64) -> Pin {
        Pin {
            id: 1,
            unit: "app1.service".into(),
            scope: "system".into(),
            auto_restart: true,
            start_time: start.map(Into::into),
            stop_time: stop.map(Into::into),
            days,
            held_at: 0,
            gave_up: false,
            last_event: None,
            last_event_at: None,
        }
    }

    #[test]
    fn times() {
        assert_eq!(parse_time("08:30"), Some(510));
        assert_eq!(parse_time("24:00"), None);
        assert_eq!(parse_time("8:30"), None);
        assert_eq!(parse_time("+8:30"), None);
        assert_eq!(parse_time("08:30:00"), None);
    }

    #[test]
    fn weekday_schedule() {
        let p = pin(Some("08:00"), Some("23:00"), 0b0011111); // Mon–Fri
        assert_eq!(due_at(&p, 0, 480), Some(Run::Start));
        assert_eq!(due_at(&p, 4, 1380), Some(Run::Stop));
        assert_eq!(due_at(&p, 5, 480), None);
        assert_eq!(due_at(&p, 0, 481), None);
    }

    #[test]
    fn overnight_stop_belongs_to_the_start_day() {
        let p = pin(Some("20:00"), Some("02:00"), 0b1000000); // Sunday only
        assert_eq!(due_at(&p, 6, 1200), Some(Run::Start));
        assert_eq!(due_at(&p, 0, 120), Some(Run::Stop)); // Monday 02:00
        assert_eq!(due_at(&p, 6, 120), None); // Sunday 02:00 is Saturday's run
    }

    #[test]
    fn late_tick_runs_only_the_latest() {
        let now = Local.with_ymd_and_hms(2026, 6, 10, 12, 5, 0).unwrap().timestamp() / 60;
        let p = pin(Some("12:01"), Some("12:03"), 0b1111111);
        assert_eq!(due_between(&p, now - 10, now), Some(Run::Stop));
        assert_eq!(due_between(&p, now - 10, now - 3), Some(Run::Start));
        assert_eq!(due_between(&p, now - 2, now), None); // minute already handled
    }

    #[test]
    fn crash_detection() {
        let mut p = pin(None, None, 127);
        let mut s = UnitState { active: "failed".into(), active_since: 1000, ..Default::default() };
        assert!(crashed(&p, &s));
        p.held_at = 1500; // stopped on purpose after it started
        assert!(!crashed(&p, &s));
        s.active_since = 2000; // started again since, then crashed
        assert!(crashed(&p, &s));
        s.active = "inactive".into();
        assert!(!crashed(&p, &s));
        s.active = "failed".into();
        p.gave_up = true;
        assert!(!crashed(&p, &s));
    }

    #[test]
    fn gives_up_after_too_many_restarts() {
        let mut t = Tries::default();
        let now = Instant::now();
        assert!(t.allow(now) && t.allow(now) && t.allow(now));
        assert!(!t.allow(now));
        assert!(t.gave_up);
        assert!(t.allow(now + RESTART_WINDOW));
    }

    #[test]
    fn reads_several_units() {
        let s = parse_states(
            "Description=App one\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nActiveEnterTimestamp=@1765451520\n\n\
Description=gone.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\nActiveEnterTimestamp=\n",
        );
        assert_eq!(s.len(), 2);
        assert_eq!((s[0].active.as_str(), s[0].active_since), ("active", 1765451520));
        assert_eq!((s[1].load.as_str(), s[1].active_since), ("not-found", 0));
    }
}
