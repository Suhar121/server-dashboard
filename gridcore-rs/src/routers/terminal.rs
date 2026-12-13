use crate::db::users::get_session;
use crate::state::AppState;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::header,
    response::IntoResponse,
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde::Deserialize;
use serde_json::Value;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

#[derive(Deserialize)]
pub struct TerminalQuery {
    pub protocol: Option<String>,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/ws/terminal", get(ws_terminal_handler))
}

async fn ws_terminal_handler(
    State(state): State<AppState>,
    Query(query): Query<TerminalQuery>,
    ws: WebSocketUpgrade,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let cookie_header = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let mut session_token = None;
    for item in cookie_header.split(';') {
        let item = item.trim();
        if let Some((k, v)) = item.split_once('=') {
            if k == state.config.session_cookie_name {
                session_token = Some(v.to_string());
                break;
            }
        }
    }

    let is_authorized = match session_token {
        Some(token) => {
            if let Ok(Some(session)) = get_session(&state.db, &token).await {
                session.role == "admin" || session.role == "operator"
            } else {
                false
            }
        }
        None => false,
    };

    if !is_authorized {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            "Unauthorized terminal access",
        )
            .into_response();
    }

    let protocol_v2 = query.protocol.as_deref() == Some("v2");

    ws.on_upgrade(move |socket| handle_terminal_socket(socket, protocol_v2))
        .into_response()
}

async fn handle_terminal_socket(socket: WebSocket, protocol_v2: bool) {
    let (mut ws_sender, mut ws_receiver) = socket.split();

    if protocol_v2 {
        let _ = ws_sender
            .send(Message::Text("__DASH_TERM_PROTOCOL_V2__".to_string()))
            .await;
    }

    let session = match PtySession::spawn() {
        Ok(s) => s,
        Err(e) => {
            let _ = ws_sender
                .send(Message::Text(format!("\r\nFailed to start shell: {e}\r\n")))
                .await;
            return;
        }
    };
    let PtySession { master, mut child, writer, mut output } = session;

    // Shell output -> browser.
    let output_task = tokio::spawn(async move {
        let mut pending: Vec<u8> = Vec::new();
        while let Some(chunk) = output.recv().await {
            pending.extend_from_slice(&chunk);
            let text = take_utf8(&mut pending);
            if !text.is_empty() && ws_sender.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
        let _ = ws_sender
            .send(Message::Close(None))
            .await;
    });

    // Browser -> shell.
    while let Some(Ok(msg)) = ws_receiver.next().await {
        match msg {
            Message::Text(text) => match serde_json::from_str::<Value>(&text) {
                Ok(val) if val.get("type").and_then(Value::as_str) == Some("input") => {
                    if let Some(data) = val.get("data").and_then(Value::as_str) {
                        let _ = writer.send(data.as_bytes().to_vec());
                    }
                }
                Ok(val) if val.get("type").and_then(Value::as_str) == Some("resize") => {
                    let cols = val.get("cols").and_then(Value::as_u64).unwrap_or(80).clamp(2, 1000) as u16;
                    let rows = val.get("rows").and_then(Value::as_u64).unwrap_or(24).clamp(2, 1000) as u16;
                    if let Ok(m) = master.lock() {
                        let _ = m.resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 });
                    }
                }
                Ok(_) => {}
                // Protocol v1 clients send raw keystrokes.
                Err(_) => {
                    let _ = writer.send(text.into_bytes());
                }
            },
            Message::Binary(bin) => {
                let _ = writer.send(bin);
            }
            Message::Close(_) => break,
            _ => {}
        }
        if output_task.is_finished() {
            break; // the shell exited
        }
    }

    // Browser went away or the shell exited: end the shell and release the
    // PTY. Waiting for the process blocks, so it runs off the async runtime.
    output_task.abort();
    drop(writer);
    tokio::task::spawn_blocking(move || {
        let _ = child.kill();
        let _ = child.wait();
        drop(master);
    });
}

/// A shell running on a pseudo-terminal, so it behaves as in a real terminal:
/// it prints its prompt, echoes keystrokes, handles Ctrl+C, colours and
/// full-screen programs, and follows the browser's window size. On Unix the
/// shell gets its own session with the PTY as its controlling terminal, so it
/// never touches the terminal GridCore itself was started from.
struct PtySession {
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    child: Box<dyn Child + Send + Sync>,
    /// Bytes to type into the shell; written on a dedicated thread.
    writer: std::sync::mpsc::Sender<Vec<u8>>,
    /// Raw output from the shell.
    output: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl PtySession {
    fn spawn() -> Result<Self, String> {
        let pair = native_pty_system()
            .openpty(PtySize { rows: 24, cols: 80, pixel_width: 0, pixel_height: 0 })
            .map_err(|e| e.to_string())?;

        let mut cmd = shell_command();
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        if let Some(home) = home_dir() {
            cmd.cwd(home);
        }

        let child = pair.slave.spawn_command(cmd).map_err(|e| e.to_string())?;
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
        let mut pty_writer = pair.master.take_writer().map_err(|e| e.to_string())?;

        let (out_tx, out_rx) = mpsc::unbounded_channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            for bytes in in_rx {
                if pty_writer.write_all(&bytes).is_err() || pty_writer.flush().is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            master: Arc::new(Mutex::new(pair.master)),
            child,
            writer: in_tx,
            output: out_rx,
        })
    }
}

#[cfg(windows)]
fn shell_command() -> CommandBuilder {
    let mut cmd = CommandBuilder::new("powershell.exe");
    cmd.arg("-NoLogo");
    cmd
}

#[cfg(not(windows))]
fn shell_command() -> CommandBuilder {
    let shell = std::env::var("SHELL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/bin/bash".to_string());
    let mut cmd = CommandBuilder::new(shell);
    cmd.arg("-l"); // login shell: loads the user's profile, like an SSH session
    cmd
}

fn home_dir() -> Option<String> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|h| std::path::Path::new(h).is_dir())
}

/// Takes the longest valid UTF-8 prefix out of `buf`, leaving an incomplete
/// multi-byte character (split across two reads) for the next call. Bytes
/// that can never be valid are replaced.
fn take_utf8(buf: &mut Vec<u8>) -> String {
    let mut out = String::new();
    loop {
        match std::str::from_utf8(buf) {
            Ok(s) => {
                out.push_str(s);
                buf.clear();
                return out;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                out.push_str(std::str::from_utf8(&buf[..valid]).unwrap_or_default());
                match e.error_len() {
                    // Bytes that can never be valid: replace and keep going.
                    Some(bad) => {
                        out.push('\u{fffd}');
                        buf.drain(..valid + bad);
                    }
                    // A character split across two reads: wait for the rest.
                    None => {
                        buf.drain(..valid);
                        return out;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::take_utf8;

    #[test]
    fn keeps_split_characters_for_the_next_read() {
        let euro = "€".as_bytes(); // 3 bytes
        let mut buf = vec![b'a', euro[0], euro[1]];
        assert_eq!(take_utf8(&mut buf), "a");
        assert_eq!(buf, &euro[..2]);
        buf.push(euro[2]);
        assert_eq!(take_utf8(&mut buf), "€");
        assert!(buf.is_empty());
    }

    #[test]
    fn replaces_invalid_bytes() {
        let mut buf = vec![b'a', 0xff, b'b'];
        assert_eq!(take_utf8(&mut buf), "a\u{fffd}b");
        assert!(buf.is_empty());
    }
}
