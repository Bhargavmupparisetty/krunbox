# `krunbox` — Cross-Platform MicroVM MCP Sandbox CLI

> Hardware-isolated Linux microVM ("terminal computer") & Model Context Protocol (MCP) server powered by `libkrun`.

`krunbox` lets AI coding agents (**Claude Code**, **Gemini CLI**, and any MCP client) safely execute shell commands, install packages, and run tests inside an ephemeral, hardware-virtualized Alpine Linux microVM—without ever mounting your host directory read-write or exposing host secrets.

---

## Architecture

`krunbox` is structured as a single Rust workspace with three crates:

| Component | Crate | Role |
| :--- | :--- | :--- |
| **Host CLI & MCP Server** | `crates/krunbox` | Interactive CLI (`doctor`, `init`, `shell`, `apply`) and pure JSON-RPC 2.0 `stdio` MCP server (`krunbox mcp`). |
| **MicroVM Worker** | `krunbox _vm-worker` | Managed child subprocess that configures `libkrun`, maps `virtio-vsock` port `5000` to a host UNIX socket, and enters `krun_start_enter()`. |
| **Guest Agent Daemon** | `crates/krunbox-guest` | Static `musl` binary (`/sbin/krunbox-guest`) listening on `AF_VSOCK:5000` inside the microVM. |
| **Wire Protocol** | `crates/krunbox-proto` | 4-byte length-prefixed JSON framing, RPC message types, and mandatory secret/hook exclusion rules. |

---

## Security & Isolation Guarantees

1. **Airlock File Sync Only (No Live R/W Mounts):** Host directories are never mounted into the microVM. `sandbox_sync_in` packages project files into a `tar.gz` stream on the host and streams it over `virtio-vsock` into `/workspace`.
2. **Mandatory Secret & Hook Exclusions (Host + Guest Defense-in-Depth):** Always blocks `.env`, `.env.*`, `.git/hooks/*`, `*.pem`, `*.key`, `id_rsa*`, and `node_modules/` on both the host packager and guest unpacker—and `krunbox apply` refuses patches targeting forbidden paths.
3. **Zero Host Secrets Inside VM:** `_vm-worker` clears its inherited environment (`env_clear()`) and always passes an explicit, curated `envp` to `krun_set_exec()`—never `NULL`. Host keys (`ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AWS_*`, etc.) never enter the microVM.
4. **Ephemeral Rootfs & Resource Caps:** Every VM session clones an ephemeral rootfs copy, enforces vCPU/RAM limits (`2 vCPU`, `1024 MiB` default), sets guest `rlimits` (`RLIMIT_NPROC`, `RLIMIT_NOFILE`), and terminates entire process groups (`SIGKILL`) on wall-clock command timeouts (default `60s`, max `300s`).
5. **Pure MCP `stdio`:** `krunbox mcp` never writes banners, spinners, or logs to `stdout`; all diagnostics go strictly to `stderr` when `--verbose` is passed.

---

## Quickstart

### 1. Prerequisites

- **Rust toolchain** with the static musl target for the guest agent:
  ```bash
  rustup target add x86_64-unknown-linux-musl   # or aarch64-unknown-linux-musl on ARM64
  ```
- **`libkrun` (v1 ABI) + `libkrunfw`**:
  - **macOS (Apple Silicon / HVF):**
    ```bash
    brew tap slp/krun && brew install libkrun
    ```
  - **Linux (KVM):** Install `libkrun` and `libkrunfw` via your distro package manager or into `~/.local/lib` / `/usr/local/lib`, and ensure your user can access `/dev/kvm`.

### 2. Build `krunbox` and the Static Guest Agent

```bash
# Build static musl guest daemon (/sbin/krunbox-guest)
cargo build -p krunbox-guest --target x86_64-unknown-linux-musl --release

# Build host CLI & MCP server
cargo build -p krunbox --release

# Optional: install into ~/.local/bin
install -m 0755 target/release/krunbox ~/.local/bin/krunbox
```

### 3. Verify System & Initialize Alpine Rootfs

```bash
# Check KVM/HVF/WHP, libkrun, libkrunfw, rootfs, and guest binary
krunbox doctor

# Download Alpine Linux minirootfs, install git/bash/curl/python3/nodejs, and inject krunbox-guest
krunbox init
```

### 4. Interactive MicroVM Shell & Patch Review

```bash
# Drop into an isolated Linux microVM shell (pass --sync to airlock-copy current project)
krunbox shell --sync

# Or run a single command inside the microVM over vsock
krunbox shell --exec "uname -a"

# Review colorized diff saved by `sandbox_diff` and apply after explicit [y/N] confirmation
krunbox apply

# Open a live terminal observer to watch LLM actions in real time
krunbox watch
```

---

## Live Observability (`krunbox watch` & `--open-terminal`)

Watch every command, live `stdout`/`stderr`, file read, blocked secret count, diff, and VM reset as your AI agent operates the microVM:

- **Manual terminal pane:** Run `krunbox watch` in any split pane or terminal window.
- **Auto-open terminal window when an agent starts:** Pass `--open-terminal` (or set `KRUNBOX_OPEN_TERMINAL=1`) to `krunbox mcp` so a detached terminal window opens automatically while keeping MCP `stdio` 100% pure JSON-RPC 2.0.

---

## AI Coding Agent Integration (MCP)

### Claude Code

Register `krunbox` as a `stdio` MCP server (add `--open-terminal` to auto-open a live watch window):

```bash
claude mcp add --transport stdio krunbox -- krunbox mcp --open-terminal
```

With custom VM resources (e.g., 4 vCPUs, 2048 MiB RAM):

```bash
claude mcp add --transport stdio krunbox -- krunbox mcp --vcpus 4 --ram-mib 2048 --open-terminal
```

### Gemini CLI

Add `krunbox` to `~/.gemini/settings.json` (or `.gemini/settings.json` in your project):

```json
{
  "mcpServers": {
    "krunbox": {
      "command": "krunbox",
      "args": ["mcp", "--open-terminal"]
    }
  }
}
```

To enable diagnostic logging to `stderr` while debugging:

```json
{
  "mcpServers": {
    "krunbox": {
      "command": "krunbox",
      "args": ["--verbose", "mcp", "--vcpus", "2", "--ram-mib", "1024"]
    }
  }
}
```

---

## Exposed MCP Tools (15 Agent OS Tools)

| Tool | Input Schema | Description |
| :--- | :--- | :--- |
| `sandbox_sync_in` | `{ "paths": ["."], "exclude": [] }` | Tars host paths (enforcing mandatory secret/hook exclusions) and streams them over `vsock` into `/workspace` with a baseline git commit. |
| `sandbox_exec` | `{ "command": "string", "timeout_secs": 60 }` | Executes any shell command (`apk add`, `pip`, `npm`, tests, builds) inside `/workspace` with process-group timeout enforcement. |
| `sandbox_read_file` | `{ "path": "string", "max_bytes": 65536 }` | Reads a file strictly confined inside `/workspace` (blocking traversal and symlink escapes). |
| `sandbox_write_file` | `{ "path": "string", "content": "string", "create_dirs": true }` | Creates/overwrites a UTF-8 file inside `/workspace` (blocks protected secret/hook paths). |
| `sandbox_list_dir` | `{ "path": ".", "max_depth": 2 }` | Lists files and directories inside `/workspace`. |
| `sandbox_search` | `{ "query": "string", "path": ".", "max_results": 50 }` | Recursively searches for a substring across files in `/workspace`. |
| `sandbox_bg_start` | `{ "command": "string" }` | Starts a background process (dev server, API, watcher) inside `/workspace`. |
| `sandbox_bg_logs` | `{ "process_id": "string", "tail_lines": 80 }` | Checks running status and reads recent stdout/stderr logs of a background process. |
| `sandbox_bg_stop` | `{ "process_id": "string" }` | Terminates a background process and its process group. |
| `sandbox_browse` | `{ "action": "open\|click\|install_browser", "url": "...", "save_text_to": "..." }` | Operates a headless browser inside the microVM (`chromium-headless` when installed, or `http-dom` over the LAN-blocking DoH proxy) and renders live in the `krunbox watch` **Browser Box**. |
| `sandbox_snapshot_save` | `{ "name": "string", "description": "string" }` | Saves a persistent named OS snapshot of the entire microVM rootfs + installed packages + `/workspace`. |
| `sandbox_snapshot_restore` | `{ "name": "string" }` | Restores and boots the microVM from a saved OS snapshot. |
| `sandbox_snapshot_list` | `{}` | Lists all saved persistent microVM OS snapshots (also via `krunbox snapshot list`). |
| `sandbox_diff` | `{}` | Runs `git add -N . && git diff` inside `/workspace`, returns the unified patch, and saves it on the host for `krunbox apply`. |
| `sandbox_reset` | `{}` | Terminates `_vm-worker`, destroys the ephemeral rootfs, and boots a fresh microVM. |

---

## Development & Testing

```bash
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
```
