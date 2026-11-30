# CLI Reference (`actentra`)

Run `actentra --help` or `actentra <command> --help` for full options.

---

## Setup, Policy & Simulation

| Command | Purpose | Example |
|---|---|---|
| `actentra --version` | Print installed Actentra version | `actentra --version` |
| `actentra provenance` | Print package version and build provenance | `actentra provenance` |
| `actentra init [DIR]` | Create `actentra.policy.yaml` scoped to `DIR` (or `--workspace`) | `actentra init --workspace .` |
| `actentra policy check <FILE>` | Validate YAML policy schema and print lint warnings | `actentra policy check actentra.policy.yaml` |
| `actentra policy canary <POLICY> <DB>` | Replay historical receipts against a candidate policy | `actentra policy canary new.yaml receipts.db` |
| `actentra dry-run -p <POLICY> -t <TOOL> -r <RES> [-v <VERB>]` | Simulate policy verdict without executing (`exit 0` allow, `1` deny/hold, `2` ask) | `actentra dry-run -p actentra.policy.yaml -t fs.read -r "path:..." -v read` |

---

## Execution, Gateways & MCP

| Command | Purpose | Example |
|---|---|---|
| `actentra run` | Evaluate and execute a single action against a policy and SQLite DB | `actentra run --help` |
| `actentra serve` | Start the HTTP gateway (`127.0.0.1:8080` by default; TLS/auth required for remote) | `actentra serve --policy actentra.policy.yaml --workspace . --port 8080` |
| `actentra mcp-proxy -p <POLICY> [--db <DB>] -- <CMD...>` | Wrap a stdio MCP server and mediate `tools/call` + `tools/list` pinning | `actentra mcp-proxy -p actentra.policy.yaml -- python my_mcp_server.py` |

---

## Audit Logs, Approvals & Lifecycle

| Command | Purpose | Example |
|---|---|---|
| `actentra verify-log <DB> [-e]` | Verify SQLite SHA-256 hash chain (and `-e` envelope hashes) | `actentra verify-log receipts.db -e` |
| `actentra export-log <DB> <OUT.jsonl>` | Export receipts to JSONL | `actentra export-log receipts.db audit.jsonl` |
| `actentra archive-log <DB> <ARCHIVE_DB> --before-seq N` | Archive older receipt records | `actentra archive-log receipts.db archive.db --before-seq 1000` |
| `actentra report <DB> --out report.html` | Generate HTML/JSON audit summary | `actentra report receipts.db --out report.html` |
| `actentra approvals list --db <DB>` | List pending `ASK` approvals | `actentra approvals list --db receipts.db` |
| `actentra approvals resolve <CROSSING_ID> --db <DB> --approve\|--deny` | Approve or deny a pending crossing | `actentra approvals resolve <id> --db receipts.db --approve` |
| `actentra lifecycle show <CROSSING_ID> --db <DB>` | Show lifecycle state for a crossing | `actentra lifecycle show <id> --db receipts.db` |
| `actentra lifecycle transitions <CROSSING_ID> --db <DB>` | Show state transition history | `actentra lifecycle transitions <id> --db receipts.db` |
| `actentra checkpoint keygen\|sign\|verify\|verify-trail` | Manage Ed25519 external audit checkpoints | `actentra checkpoint --help` |
| `actentra warrant issue\|verify` | Issue and verify Ed25519 capability warrants | `actentra warrant --help` |

---

## Bundled Examples & Documentation

| Command | Purpose | Example |
|---|---|---|
| `actentra examples list [--json]` | List runnable bundled examples | `actentra examples list` |
| `actentra examples run <NAME>` | Run a bundled example in the active Python environment | `actentra examples run minimal_file_write` |
| `actentra examples export [DEST] [--force]` | Copy bundled examples to a local directory | `actentra examples export ./actentra-examples` |
| `actentra docs list [--json]` | List bundled Markdown documentation files | `actentra docs list` |
| `actentra docs path <ALIAS>` | Print filesystem path to a bundled doc | `actentra docs path quickstart` |
| `actentra docs show <ALIAS>` | Print bundled Markdown doc to stdout | `actentra docs show policy-reference` |
