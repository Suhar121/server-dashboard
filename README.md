<div align="center">

# GridCore

**A self-hosted dashboard for monitoring, deploying to and administering one server.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg)](https://www.rust-lang.org/)
[![axum](https://img.shields.io/badge/axum-0.7-lightgrey.svg)](https://github.com/tokio-rs/axum)
[![SQLite](https://img.shields.io/badge/SQLite-3-lightgrey.svg)](https://www.sqlite.org/)

GridCore is a single Rust binary (axum + SQLite) that serves a frameworkless HTML/CSS/JS frontend. From one page you can watch system health, run uptime checks, manage Docker, deploy apps, browse files and open a terminal in the browser.

[Getting started](#getting-started) · [Upgrading from 2.x](#upgrading-from-2x-python) · [Features](#features) · [API reference](#api-reference) · [Contributing](CONTRIBUTING.md)

</div>

---

## Features

| Area | What it does |
|---|---|
| **Overview** | Live CPU, memory, container and power cards with load meters, a resource trend chart, per-core CPU load, a headroom gauge, pinned ports and an operations to-do list |
| **Uptime monitoring** | HTTP(S), TCP port, disk, CPU and memory monitors with heartbeat history, pause and clear, and real-time updates over WebSocket |
| **Status pages** | Public status pages at `/status/{slug}` with grouped components and incident banners, no login required |
| **Alerts** | Telegram notifications for downtime and recovery, alert rules, login alerts |
| **Docker** | List containers, start/stop/restart them and read their logs |
| **Deploy apps** | Deploy from templates or a GitHub repository, then start, stop and read logs per app |
| **Files** | Sortable file table with filter, read/edit, upload (files or folders, drag and drop), download, chmod, mkdir, git clone, and an `.env` editor |
| **Terminal** | Tabbed browser shells over WebSocket with connection state, reconnect and command history |
| **Access** | Users and roles, audit log, SSH key manager, Cloudflared route list |
| **AI assistant** | Optional chat and analysis via Gemini or an OpenAI-compatible API (OpenAI, NVIDIA) |

---

## Screenshots

| Dashboard | Terminal |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Terminal](docs/screenshots/terminal.png) |

| Files | Deploy apps | Docker |
|---|---|---|
| ![Files](docs/screenshots/file_manager.png) | ![Deploy apps](docs/screenshots/deploy_apps.png) | ![Docker](docs/screenshots/docker_manager.png) |

---

## Getting started

### Requirements

- [Rust](https://rustup.rs/) (stable) to build
- Linux is the main target. Windows works for development.
- Optional: `docker` for the Docker and deploy pages, `git` for cloning, a Telegram bot for alerts

### Build and run

```bash
git clone https://github.com/Suhar121/server-dashboard.git
cd server-dashboard
cp .env.example .env          # then edit it, see below

cd gridcore-rs
cargo build --release
./target/release/gridcore
```

Open `http://<server>:8000/` and sign in with `ADMIN_USERNAME` / `ADMIN_PASSWORD` from `.env`.

The server loads the first `.env` it finds in the directory you start it in or any parent directory. Relative paths such as `USERS_DB_PATH` resolve from the directory you start it in.

> **Set `ADMIN_PASSWORD` before the first start.** If it is empty, the admin account is created as `admin` / `admin123`. Change it right away under the key icon in the sidebar.

### Run as a service (systemd)

```ini
# /etc/systemd/system/gridcore.service
[Unit]
Description=GridCore dashboard
After=network.target

[Service]
WorkingDirectory=/home/<user>/server-dashboard/gridcore-rs
ExecStart=/home/<user>/server-dashboard/gridcore-rs/target/release/gridcore
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now gridcore
```

### Development

```bash
cd gridcore-rs
cargo run
```

A debug build serves the frontend straight from `frontend/`, so HTML, CSS and JS edits show up on reload without a rebuild. A release build embeds the frontend into the binary.

---

## Upgrading from 2.x (Python)

Version 3.0 replaces the FastAPI backend with the Rust server. `backend/`, `requirements.txt` and the uvicorn command no longer exist.

```bash
pkill -f "uvicorn backend.main"     # stop the old server first
git pull
mv users.db users.db.v2-backup      # keep the 2.x database aside
cp .env.example .env                # if you don't have one; set ADMIN_PASSWORD
cd gridcore-rs && cargo build --release
USERS_DB_PATH=../users.db ./target/release/gridcore
```

- **Start from a new database.** The Rust server creates missing tables but does not add columns to existing ones. A 2.x `users.db` has an older `audit_logs` table without the `role` column, so logins fail against it. Re-create users, monitors and pinned ports after the upgrade.
- **Never run the old Python server against a 3.0 database.** Logins fail with `NOT NULL constraint failed: audit_logs.role`, and every login after that fails with `database is locked`.
- PM2 management was not ported.
- After the new server runs, you can delete the old `venv/` and `backend/` folders.

---

## Configuration

Set these in `.env` (template: [.env.example](.env.example)).

| Variable | Description | Default |
|---|---|---|
| `HOST` | Address to listen on | `0.0.0.0` |
| `PORT` | Port to listen on | `8000` |
| `USERS_DB_PATH` | SQLite database file | `../users.db` |
| `ADMIN_USERNAME` | Admin account created on first start if missing | `admin` |
| `ADMIN_PASSWORD` | Password for that account | `admin123` |
| `SESSION_TIMEOUT_MINUTES` | How long a login lasts | `30` |
| `SERVER_NAME` | Name shown in the sidebar and in Telegram alerts | host name |
| `BOT_TOKEN` | Telegram bot token | — |
| `CHAT_ID` | Telegram chat ID | — |
| `GEMINI_API_KEY` | Enables the AI assistant with Gemini | — |
| `OPENAI_API_KEY` or `NVIDIA_API_KEY` | Enables the AI assistant with an OpenAI-compatible API | — |
| `OPENAI_BASE_URL` | Chat completions endpoint for that API | OpenAI |
| `OPENAI_MODEL` | Model name for that API | `gpt-4o-mini` |

Never commit a real `.env`. Keep real values local and placeholders in `.env.example`.

---

## Roles

| Role | Can |
|---|---|
| **viewer** | See dashboards, metrics, ports, containers and logs |
| **operator** | Everything a viewer can, plus run and stop services, use the terminal, edit to-dos and download files |
| **admin** | Everything, including users, audit log, alert rules, SSH keys, Cloudflared, deploys and the full file manager |

- An admin adds users from the Team page. Self-registration only works while the database has no users.
- You can't change your own role or delete your own account.

---

## API reference

All routes except login, `/auth/status` and the public status pages need a session cookie. Base URL: `http://<server>:8000`.

<details>
<summary><strong>Auth and users</strong></summary>

| Method | Path | Description |
|---|---|---|
| `GET` | `/auth/status` | Whether initial setup is needed |
| `POST` | `/auth/login` | Sign in |
| `POST` | `/auth/register` | Create the first user (disabled once any user exists) |
| `POST` | `/auth/logout` | Sign out |
| `GET` | `/auth/me` | Current user |
| `POST` | `/auth/change-password` | Change your password |
| `GET` `POST` | `/auth/users` | List or create users (admin) |
| `PATCH` | `/auth/users/{username}/role` | Change a role (admin) |
| `DELETE` | `/auth/users/{username}` | Delete a user (admin) |

</details>

<details>
<summary><strong>Metrics</strong></summary>

| Method | Path | Description |
|---|---|---|
| `GET` | `/server-info` | Server name and host |
| `GET` | `/system` | CPU (total and per core), memory |
| `GET` | `/battery` | Battery or mains power |
| `GET` | `/ports` | Listening ports |
| `GET` | `/check-port/{port}` | Check one port |

</details>

<details>
<summary><strong>State, alerts and admin</strong></summary>

| Method | Path | Description |
|---|---|---|
| `GET` `POST` | `/state/pinned-ports` | List or pin ports |
| `DELETE` | `/state/pinned-ports/{port}` | Unpin a port |
| `GET` `POST` | `/state/todos` | List or add to-dos |
| `PATCH` `DELETE` | `/state/todos/{id}` | Update or delete a to-do |
| `GET` | `/audit-logs` | Audit log |
| `GET` `POST` | `/alert-rules` | List or create alert rules |
| `PATCH` `DELETE` | `/alert-rules/{id}` | Update or delete an alert rule |
| `GET` `PATCH` | `/settings/login-alerts` | Login alert setting |
| `GET` `POST` | `/ssh/keys` | List or add SSH keys |
| `DELETE` | `/ssh/keys/{id}` | Remove an SSH key |
| `GET` | `/cloudflared/routes` | List Cloudflared routes |
| `POST` | `/notify` | Send a Telegram message |

</details>

<details>
<summary><strong>Uptime and status pages</strong></summary>

| Method | Path | Description |
|---|---|---|
| `GET` `POST` | `/api/monitors` | List or create monitors |
| `GET` `PUT` `DELETE` | `/api/monitors/{id}` | Read, update or delete a monitor |
| `GET` | `/api/monitors/{id}/heartbeats` | Heartbeat history |
| `POST` | `/api/monitors/{id}/pause` | Pause or resume |
| `POST` | `/api/monitors/{id}/clear` | Clear history |
| `POST` | `/api/settings/telegram/test` | Send a test alert |
| `GET` | `/api/system/drives` | Drives and disk use |
| `GET` | `/api/status-pages` | List status pages |
| `GET` `POST` | `/api/status-page` | Read the default page or save one |
| `GET` `DELETE` | `/api/status-page/{slug}` | Read or delete a page |
| `POST` | `/api/status-page/incident` | Post an incident |
| `DELETE` | `/api/status-page/incident/{id}` | Resolve an incident |
| `GET` | `/status`, `/status/{slug}` | Public status page |
| `WS` | `/ws/uptime` | Live monitor events |

</details>

<details>
<summary><strong>Docker and deploy</strong></summary>

| Method | Path | Description |
|---|---|---|
| `GET` | `/docker/containers` | List containers |
| `POST` | `/docker/action` | Start, stop or restart a container |
| `GET` | `/docker/logs/{id}` | Container logs |
| `GET` | `/deploy/templates` | App templates |
| `GET` | `/deploy/templates/{id}` | One template |
| `POST` | `/deploy/` | Deploy from a template |
| `GET` | `/deploy/apps` | Deployed apps |
| `POST` | `/deploy/apps/{id}/action` | Start, stop or restart an app |
| `GET` | `/deploy/apps/{id}/logs` | App logs |
| `POST` | `/deploy/github/analyze` | Inspect a GitHub repository |
| `POST` | `/deploy/github/deploy` | Deploy a GitHub repository |
| `GET` | `/deploy/github/status/{id}` | Deploy progress |
| `DELETE` | `/deploy/github/{id}` | Remove a GitHub deploy |

</details>

<details>
<summary><strong>Files and terminal</strong></summary>

| Method | Path | Description |
|---|---|---|
| `GET` | `/files/browse?path=` | List a folder |
| `POST` | `/files/read` | Read a file |
| `POST` | `/files/write` | Write a file |
| `POST` | `/files/delete` | Delete a file or folder |
| `POST` | `/files/mkdir` | Create a folder |
| `POST` | `/files/chmod` | Change permissions |
| `POST` | `/files/git-clone` | Clone a repository |
| `GET` | `/files/download` | Download a file |
| `POST` | `/files/upload?path=` | Upload files |
| `WS` | `/ws/terminal?protocol=v2` | Terminal session |

</details>

<details>
<summary><strong>AI assistant</strong></summary>

| Method | Path | Description |
|---|---|---|
| `GET` | `/ai/status` | Whether a provider is configured |
| `POST` | `/ai/chat` | Chat |
| `POST` | `/ai/analyze` | Analyze server state |

</details>

---

## Project layout

```
server-dashboard/
├── gridcore-rs/              # Rust server
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs           # Startup, routing
│       ├── config.rs         # Settings from .env
│       ├── routers/          # auth, metrics, admin, uptime, docker, deploy, files, terminal, ai
│       ├── services/         # Uptime engine
│       ├── db/               # Schema and user/session storage
│       ├── middleware/       # Auth
│       └── static_embed.rs   # Serves the frontend
├── frontend/
│   ├── index.html            # The app
│   ├── status.html           # Public status page
│   └── static/
│       ├── css/astryx.css    # Design tokens and page styles
│       └── js/               # One file per page
├── docs/
├── .env.example
└── LICENSE
```

---

## Security

- Passwords are hashed with PBKDF2-HMAC-SHA256 (150,000 iterations, random salt).
- Sessions are random tokens stored in SQLite, so they survive restarts. They expire after `SESSION_TIMEOUT_MINUTES`.
- The session cookie is `HttpOnly` and `SameSite=Lax`. It is **not** marked `Secure`, so put the dashboard behind HTTPS (a reverse proxy or a Cloudflare tunnel) if it is reachable from outside your network.
- The terminal, file manager and deploy pages give real control of the server. Only give `operator` and `admin` to people you trust.

Before exposing GridCore to the internet:

- [ ] Set a strong `ADMIN_PASSWORD`, or change the default after the first login
- [ ] Serve it over HTTPS
- [ ] Rotate any Telegram or AI keys that were ever committed
- [ ] Back up `users.db`

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `NOT NULL constraint failed: audit_logs.role`, then `database is locked` | The old Python server is still running against an upgraded database. Stop uvicorn and run `gridcore`. |
| Can't sign in | Check `ADMIN_USERNAME` / `ADMIN_PASSWORD` in `.env`, and that `USERS_DB_PATH` points to the database you expect and is writable |
| No containers | Make sure `docker ps` works for the user running GridCore |
| Terminal won't connect | You need the `operator` or `admin` role. On Linux, check that `$SHELL` exists. |
| Telegram alerts don't arrive | Check `BOT_TOKEN` and `CHAT_ID`, then use the test button in the Telegram settings |

---

## Known limitations

- The terminal runs the shell over pipes, not a PTY. Full-screen programs like `vim` and `top` don't work, and error output (stderr) is not shown.
- Cloudflared routes can be listed but not created from the dashboard.
- Large folders are listed without pagination.
- There is no built-in backup or restore.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

1. Fork the repository
2. Create a branch from `dev` (`git checkout -b feature/my-change dev`)
3. Commit your changes
4. Push and open a pull request into `dev`

---

## License

MIT, see [LICENSE](LICENSE).
