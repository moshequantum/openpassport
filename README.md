<div align="center">

<img src="docs/assets/openpassport-banner.svg" alt="OpenPassport Banner" width="100%">

# 🌐 OpenPassport

**The Deterministic Context & Cryptographic Integrity Engine for AI Agents**

[![Release](https://img.shields.io/github/v/release/moshequantum/openpassport?color=00E5FF&label=Release&style=flat-square)](https://github.com/moshequantum/openpassport/releases)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D%201.24-7C4DFF?style=flat-square&logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/License-Apache--2.0-00E676?style=flat-square)](LICENSE)
[![Verification](https://img.shields.io/badge/Integrity-SHA--256%20Deterministic-FFD600?style=flat-square)](#cryptographic-integrity-seal)
[![MCP](https://img.shields.io/badge/MCP-Native%20Server-white?style=flat-square&logo=anthropic)](#model-context-protocol-mcp)

<p align="center">
  Stop context drift and LLM hallucinations. OpenPassport compiles raw business discovery into an immutable, cryptographically sealed 7-layer semantic context package backed by a transactional SQLite + FTS5 engine and a native Go MCP server.
</p>

[Quickstart](#quickstart) • [The 7 Semantic Layers](#the-7-canonical-layers) • [Precedence Hierarchy](#mathematical-precedence-hierarchy) • [CLI Reference](#cli-reference) • [SQLite-First Workflow](#sqlite-first-transactional-workflow) • [MCP Server](#model-context-protocol-mcp) • [Security](#security)

</div>

---

## ⚡ The Problem: Context Drift in the Agentic Age

When autonomous AI agents (Cursor, Claude Code, Windsurf, Devin) build or maintain software, they suffer from three fatal flaws:
1. **Context Drift:** Multi-turn conversations degrade prompt fidelity over time.
2. **Ungrounded Hallucinations:** Agents invent non-existent APIs, violate business constraints, and generate toxic copy without rigid guardrails.
3. **No Cryptographic Provenance:** There is no tamper-proof guarantee that the rules given to an agent match the originator's authoritative baseline.

**OpenPassport solves this at the architectural layer.** It treats business and technical context as compiled, versioned, and cryptographically verified code.

---

## 🏛️ The 7 Canonical Layers

An OpenPassport project organizes all truth into 7 deterministic Markdown layers:

```
docs/passport-context/
├── .gitattributes          # Enforces strict LF (\n) line endings
├── 01-IDENTITY.md          # Core identity: What the entity is and what it is NOT
├── 02-DOCTRINE.md          # Operating axioms, reasoning foundations & anti-slop rules
├── 03-VOICE.md             # Vocabulary whitelist/blacklist & conversational register
├── 04-OFFER.md             # Catalog closure: Deliverables, scope boundaries & pricing
├── 05-GOVERNANCE.md        # Safety precedence, legal boundaries & liability disclaimers
├── 06-CURRENT-STATE.md     # Active metrics and state with strict timestamp (asOf)
├── 07-EVIDENCE.md          # Claims verification & 5-state epistemological audit
├── MASTER-PROMPT.md        # Unified machine prompt with strict precedence rules
├── manifest.json           # Self-sealing manifest with SHA-256 hashes per layer
└── generation.receipt.json # Build receipt with compilation metadata
```

| Layer | Domain | Purpose & Epistemic Rule |
|---|---|---|
| `01-IDENTITY.md` | Core Brand Identity | Definitive boundaries: explicitly defines what the product/founder is and is NOT. |
| `02-DOCTRINE.md` | Epistemic Philosophy | Immutable axioms guiding agent reasoning and rejecting generic hype. |
| `03-VOICE.md` | Tone & Vocabulary | Contrast matrix (*Never Say* vs. *Always Say*); approved and forbidden terms. |
| `04-OFFER.md` | Closed Commercial Catalog | Exact deliverables, currency invariants, scope limits, and refund rules. |
| `05-GOVERNANCE.md` | Authority & Safety | AI disclaimers, escalation gates, human-in-the-loop triggers, liability boundaries. |
| `06-CURRENT-STATE.md` | Operational Reality | Dynamic business status bounded by an explicit cutoff date (`asOf: YYYY-MM-DD`). |
| `07-EVIDENCE.md` | Claims Verification | Every marketing or technical claim classified across 5 epistemological states. |

---

## ⚖️ Mathematical Precedence Hierarchy

When conflicting instructions arise during LLM execution, OpenPassport enforces an invariant decision hierarchy injected into `MASTER-PROMPT.md`:

$$\text{Owner Direct Instruction} > \text{Governance (05)} > \text{Identity / Doctrine (01, 02)} > \text{Offer (04)} > \text{Voice (03)} > \text{Evidence (07)} > \text{Current State (06)} > \text{LLM Prior Knowledge}$$

If an agent is prompted to "recommend a free consultation" but `04-OFFER.md` specifies a closed paid catalog and `05-GOVERNANCE.md` forbids uncompensated work, **the agent fails closed** and respects the governance layer.

---

## 🔒 Cryptographic Integrity Seal

OpenPassport guarantees deterministic reproducibility across all operating systems:
1. **Pure LF Line Endings:** Text files (`.md`, `.json`, `.txt`) require strictly Unix LF (`\n`). Verification rejects CRLF (`0x0D 0x0A`) immediately in strict mode.
2. **Deterministic Hashes:** Every layer receives a raw-byte SHA-256 checksum in `manifest.json`.
3. **Self-Sealing Manifest:** To verify the manifest itself without circular dependency, the `manifest.json` entry sha256 placeholder is set to 64 zeros (`0000000000000000000000000000000000000000000000000000000000000000`), formatted with 2 spaces indent, and hashed to produce the final cryptographic seal.

---

## 🚀 Quickstart

### 1. Download Binary
Download pre-compiled binaries for Windows, macOS, or Linux from the [Releases page](https://github.com/moshequantum/openpassport/releases).

Or install via Go:
```bash
go install github.com/moshequantum/openpassport/cmd/openpassport@latest
```

### 2. Initialize a Context Package
```bash
openpassport init ./docs/passport-context --name "MyEnterprise" --originator "Founder Name"
```

### 3. Audit & Lint
```bash
openpassport lint ./docs/passport-context
```

### 4. Build & Seal with SHA-256
```bash
openpassport build ./docs/passport-context --as-of 2026-11-05
```

### 5. Verify Integrity
```bash
openpassport verify ./docs/passport-context
```

Output:
```
🔒 Verificando integridad criptográfica en: ./docs/passport-context
🎉 [100% PASS] Todos los archivos verificados con hashes SHA-256 e integridad LF determinista.
```

---

## 💻 CLI Reference

| Command | Arguments & Flags | Description |
|---|---|---|
| `init` | `[dir] [--name <str>] [--originator <str>]` | Scaffolds the 7 layers, `.gitattributes`, and `MASTER-PROMPT.md`. |
| `lint` | `[dir] [--json]` | Audits formatting, CRLF presence, and layer completeness. |
| `build` | `[dir] [--as-of YYYY-MM-DD] [--fix-crlf]` | Normalizes content, computes SHA-256 hashes, and deterministically seals `manifest.json`. |
| `verify` | `[dir] [--json]` | Read-only verification of cryptographic checksums and LF contract. |
| `diff` | `[dir] [--json]` | Shows `modified`, `missing`, `crlf`, and `untracked` drift against `manifest.json`. |
| `export` | `[dir] [--profile <id>] [--out <file.tar.gz>]` | Verifies integrity and packages an authenticated deterministic profile bundle. |
| `import` | `[dir] [--db <file>]` | Imports a passport directory into a local `passport.db` (SQLite-First). |
| `set` | `[db] --layer <key> (--text <str> \| --file <path>) [--reason <str>] [--author <str>]` | Atomically updates a layer in SQLite, records a revision, re-indexes FTS5, and re-seals `manifestSelfHash`. |
| `history` | `[db] [--limit <n>]` | Lists layer revision history stored in SQLite. |
| `rollback` | `[db] --rev <id> [--author <str>]` | Restores a layer to a prior revision and re-seals `manifest.json`. |
| `render` | `[db] [--profile <id>] [--out <file.md>]` | Compiles the passport from SQLite into a single unified Markdown document. |
| `mcp` | `[--passport <dir>] [--db <file>] [--read-only] [--remote <url>] [--token <tok>]` | Starts the native Go + SQLite MCP `stdio` server or bridges to a remote HTTPS/OAuth endpoint. |
| `login` | `--remote <url>` | Authenticates via OAuth 2.1 + PKCE (`S256`) and stores credentials securely (`0600`). |
| `update` | `[--check]` | Checks GitHub Releases for a newer binary and verifies `SHA256SUMS`. |
| `version` | — | Displays the current CLI version and standard specification. |

> **Global Flag:** Pass `--no-emoji` to disable emoji output for CI/CD logs.

### Exit Codes:
* `0`: Success / Verification PASS.
* `1`: Verification, linting, or integrity failure.
* `2`: Syntax, argument, or usage error.

---

## 🗄️ SQLite-First Transactional Workflow

Starting in `v1.3.0`, OpenPassport supports a **SQLite-First** lifecycle (`modernc.org/sqlite`, zero CGO) with FTS5 full-text indexing and atomic revision tracking:

```bash
# 1. Import a sealed directory into passport.db
openpassport import ./docs/passport-context --db ./passport.db

# 2. Mutate a layer atomically (records revision, updates FTS5, re-seals manifestSelfHash)
openpassport set ./passport.db --layer state --text "# Current State\nasOf: 2026-12-07\n" --reason "Update cutoff"

# 3. Inspect revision history or rollback
openpassport history ./passport.db --limit 10
openpassport rollback ./passport.db --rev 1

# 4. Compile into a single master document
openpassport render ./passport.db --profile core-public --out ./PASSPORT.md
```

---

## 🤖 Model Context Protocol (MCP)

OpenPassport ships with a native **Go + SQLite** MCP server built directly into the `openpassport` binary (zero Node.js runtime required). Connect it directly to **Cursor**, **Claude Desktop**, **Antigravity**, or **Windsurf**:

```json
{
  "mcpServers": {
    "openpassport": {
      "command": "openpassport",
      "args": ["mcp", "--db", "./passport.db"]
    }
  }
}
```

> Pass `--passport ./docs/passport-context` alongside `--db` if you want to sync from a Markdown directory on startup.

You can also authenticate via OAuth 2.1 + PKCE (`openpassport login`) and bridge a local stdio client to a remote HTTPS MCP endpoint (such as MultiversaOS Cloud Runtime):

```bash
openpassport login --remote https://mcp.multiversa.group/mcp
```

```json
{
  "mcpServers": {
    "openpassport-cloud": {
      "command": "openpassport",
      "args": ["mcp", "--remote", "https://mcp.multiversa.group/mcp"]
    }
  }
}
```

### Exposed Capabilities:
* **Resources (10):** `passport://identity`, `passport://doctrine`, `passport://voice`, `passport://offer`, `passport://governance`, `passport://current-state`, `passport://state`, `passport://evidence`, `passport://manifest`, `passport://master-prompt`.
* **Tools (8):**
  * `get_passport_manifest` — Retrieves the cryptographic manifest and metadata.
  * `get_passport_layer` / `get_layer_content` — Reads a canonical layer by key (`layer` or `layer_key`).
  * `check_claim_evidence` — Queries FTS5-indexed layers and `07-EVIDENCE.md` for claim verification.
  * `resolve_context` — **Fail-Closed** context resolution enforcing the mathematical precedence hierarchy, profile visibility, and optional `query`/`layer_keys` filtering.
  * `verify_passport_integrity` — Audits SHA-256 checksums, `manifestSelfHash`, and LF line endings.
  * `update_passport_layer` — Atomically updates a layer in SQLite, stores a revision, re-indexes FTS5, and re-seals `manifestSelfHash`.
  * `render_unified_passport` — Compiles the passport from SQLite into a single master Markdown document.

---

## 🧩 Architecture & Verification

* **Pure-Go Engine (`cmd/openpassport`, `internal/passport`, `internal/store`, `internal/mcp`, `pkg/verify`):** Single-binary CLI, pure-Go SQLite + FTS5 store (`modernc.org/sqlite`, zero CGO, zero Node.js), and native JSON-RPC 2.0 MCP server + OAuth 2.1 / HTTPS remote bridge.
* **Golden Cryptographic Vectors ([`testdata/vectors/`](testdata/vectors/manifest.json)):** Canonical SHA-256 and LF normalization test suite for verifying any external client or verifier implementation.

---

## 🛡️ Security

OpenPassport treats context security as a critical boundary:
* Path traversal attempts (`..`, absolute paths) are rejected at the parser level via canonical `SafeJoin`.
* MCP resolution operates in **fail-closed** mode: missing profiles or invalid manifests halt immediately without exposing private context.
* For vulnerability reporting, see [SECURITY.md](SECURITY.md).

---

## 📄 License

OpenPassport is open-source software licensed under the **[Apache-2.0 License](LICENSE)**.

Designed and maintained by **[Multiversa Group LLC](https://multiversa.group)**.
