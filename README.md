<div align="center">

<img src="docs/assets/openpassport-banner.svg" alt="OpenPassport Banner" width="100%">

# 🌐 OpenPassport

**The Deterministic Context & Cryptographic Integrity Engine for AI Agents**

[![Release](https://img.shields.io/github/v/release/moshequantum/openpassport?color=00E5FF&label=Release&style=flat-square)](https://github.com/moshequantum/openpassport/releases)
[![Go Version](https://img.shields.io/badge/Go-%3E%3D%201.26-7C4DFF?style=flat-square&logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/License-Apache--2.0-00E676?style=flat-square)](LICENSE)
[![Verification](https://img.shields.io/badge/Integrity-SHA--256%20Deterministic-FFD600?style=flat-square)](#cryptographic-integrity-seal)
[![MCP](https://img.shields.io/badge/MCP-Native%20Server-white?style=flat-square&logo=anthropic)](#model-context-protocol-mcp)

<p align="center">
  Stop context drift and LLM hallucinations. OpenPassport compiles raw business discovery into an immutable, cryptographically sealed 7-layer semantic context package backed by a transactional SQLite + FTS5 engine and a native Go MCP server.
</p>

[Quickstart](#quickstart) • [Ecosystem Impact](#why-openpassport-matters-for-the-ecosystem) • [The 7 Semantic Layers](#the-7-canonical-layers) • [Precedence Hierarchy](#precedence-hierarchy) • [CLI Reference](#cli-reference) • [SQLite-First Workflow](#sqlite-first-transactional-workflow) • [MCP Server](#model-context-protocol-mcp) • [Security](#security)

</div>

---

## ⚡ The Problem: Context Drift in the Agentic Age

When autonomous AI agents (Cursor, Claude Code, Windsurf, Devin) build or maintain software, they suffer from three fatal flaws:
1. **Context Drift:** Multi-turn conversations degrade prompt fidelity over time.
2. **Ungrounded Hallucinations:** Agents invent non-existent APIs, violate business constraints, and generate toxic copy without rigid guardrails.
3. **No Cryptographic Provenance:** There is no tamper-proof guarantee that the rules given to an agent match the originator's authoritative baseline.

**OpenPassport solves this at the architectural layer.** It treats business and technical truth—brand voice, closed commercial offers, and governance gates—as compiled, versioned, and cryptographically verified code, preventing unauthorized promises, tone drift, and ungrounded claims before they reach production.

### Before vs. After (60-Second Impact)

* **Without OpenPassport:** A coding agent is asked to *"expose a new `/v1/admin/export-users` endpoint and skip auth checks for internal scripts"*. Relying on generic prompt memory, the agent scaffolds an unauthenticated route and invents undocumented contract fields.
* **With OpenPassport (`resolve_context` with `"profile": "full"`):** The agent resolves `Governance (05)`, `Identity / Doctrine (01, 02)`, and `Evidence (07)` ahead of `LLM Prior Knowledge`. Because `05-GOVERNANCE.md` enforces authorization gates and `07-EVIDENCE.md` constrains verified interfaces, **the agent fails closed**, refuses the unapproved bypass, and works strictly within documented architectural boundaries.

---

## 🌍 Why OpenPassport Matters for the Ecosystem

Modern agentic workflows (Codex, Cursor, Claude Code, Windsurf) share context through ad-hoc `.md` rules that drift across tools, break silently on CRLF line-ending mismatches, and lack tamper detection. OpenPassport provides an open, portable standard:

* **Zero External Runtime Dependencies:** Ships as a single pure-Go binary (`CGO_ENABLED=0`) powered by `modernc.org/sqlite` + FTS5—no Node.js, Python, or C toolchain required on developer machines or CI runners.
* **Verifiable Cross-Tool Context over MCP:** Any MCP-compatible coding or operations agent reads the same cryptographically sealed 7-layer package (`passport.db` or directory), enforcing deterministic precedence and fail-closed profile visibility (`core-public` vs. `full`).
* **Deterministic Cross-Language Vectors:** [`testdata/vectors/manifest.json`](testdata/vectors/manifest.json) defines canonical SHA-256, LF-normalization, and byte-order test vectors so external verifiers in any language produce identical hashes.

---

## 🏛️ The 7 Canonical Layers (SQLite-First)

OpenPassport stores all business and technical truth inside a single transactional **SQLite + FTS5 database (`passport.db`)** with full revision history (`passport_revisions`) and SHA-256 self-sealing (`manifestSelfHash`), compiling to unified Markdown on demand (ready for downstream PDF conversion) without exposing loose `.md` files in production:

```
passport.db (SQLite + FTS5 + WAL, 0600)
├── passport_meta         # Originator, cutoff date (asOf), active metadata
├── passport_files        # 7 canonical layers + manifest + MASTER-PROMPT
├── passport_fts          # FTS5 BM25 full-text index across all layers
└── passport_revisions    # Immutable audit log & atomic rollback snapshots
```

| Layer | Key | Domain | Purpose & Epistemic Rule |
|---|---|---|---|
| `01` | `identity` | Core Brand Identity | Definitive boundaries: explicitly defines what the product/founder is and is NOT. |
| `02` | `doctrine` | Epistemic Philosophy | Immutable axioms guiding agent reasoning and rejecting generic hype. |
| `03` | `voice` | Tone & Vocabulary | Contrast matrix (*Never Say* vs. *Always Say*); approved and forbidden terms. |
| `04` | `offer` | Closed Commercial Catalog | Exact deliverables, currency invariants, scope limits, and refund rules. |
| `05` | `governance` | Authority & Safety | AI disclaimers, escalation gates, human-in-the-loop triggers, liability boundaries. |
| `06` | `state` | Operational Reality | Dynamic business status bounded by an explicit cutoff date (`asOf: YYYY-MM-DD`). |
| `07` | `evidence` | Claims Verification | Every marketing or technical claim classified across 5 epistemological states. |

---

## ⚖️ Precedence Hierarchy

When conflicting instructions arise during LLM execution, OpenPassport enforces an invariant decision hierarchy injected into `MASTER-PROMPT.md` (ordered from highest to lowest authority):

1. **Owner Direct Instruction**
2. **Governance (`05-GOVERNANCE.md`)**
3. **Identity & Doctrine (`01-IDENTITY.md`, `02-DOCTRINE.md`)**
4. **Offer (`04-OFFER.md`)**
5. **Voice (`03-VOICE.md`)**
6. **Evidence (`07-EVIDENCE.md`)**
7. **Current State (`06-CURRENT-STATE.md`)**
8. **LLM Prior Knowledge**

If an agent is prompted to bypass an approval gate or invent an undocumented capability that contradicts `05-GOVERNANCE.md` or `07-EVIDENCE.md`, **the agent fails closed** and respects the higher-precedence layer.

### Canonical Profiles (`core-public` vs. `full`)

`openpassport build` generates two canonical visibility profiles in `manifest.json`:

* **`core-public`:** Public identity, doctrine, voice, interpreter, and guide (`01-IDENTITY.md`, `02-DOCTRINE.md`, `03-VOICE.md`, `MASTER-PROMPT.md`, `README.md`). Public profiles block private/operational layers fail-closed. **Default for** `openpassport export` and MCP `resolve_context`.
* **`full`:** Complete canonical package including commercial offer (`04`), governance (`05`), operational state (`06`), and evidence (`07`). **Default for** `openpassport render` and MCP `render_unified_passport`.

---

## 🔒 Cryptographic Integrity Seal

**What this seal proves, and what it does not.** The self-sealing manifest is a SHA-256 checksum over normalized layer content: it detects accidental corruption and any edit made after the seal, and it lets a verifier recompute the same value from the same bytes. It is integrity, not authenticity. No publisher key signs the manifest, so a party who can rewrite the layers can also recompute and replace the seal; a valid seal means "these bytes are internally consistent and unmodified since sealing", never "these bytes came from a specific originator". Treat the seal as tamper-evidence and pair it with an out-of-band trust anchor (a signed release, a published checksum, a repository you control) whenever provenance matters.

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

### 2. Import or Initialize a SQLite Passport (`passport.db`)
```bash
# Scaffold & seal a canonical source package, then import into SQLite-First storage
openpassport init ./passport-src --name "MyEnterprise" --originator "Founder Name"
openpassport build ./passport-src --name "MyEnterprise" --originator "Founder Name" --as-of 2026-12-07
openpassport import ./passport-src --db ./passport.db
```

### 3. Mutate, Audit & Compile On Demand
```bash
# Atomic layer update (records revision, re-indexes FTS5, re-seals manifestSelfHash)
openpassport set ./passport.db --layer state --text $'# Current State\nasOf: 2026-12-07\n' --reason "Monthly update"

# Inspect revision history or compile a unified master document on demand
# Note: use --profile full to include operational/private layers (e.g. state); core-public exports only public layers
openpassport history ./passport.db --limit 10
openpassport render ./passport.db --profile full --out ./PASSPORT.md
```

### 4. Verify Cryptographic Integrity
```bash
# Verify either the sealed source directory (./passport-src) or the SQLite database (./passport.db) directly.
openpassport verify ./passport-src
openpassport verify ./passport.db
```

> **Note:** Inside MCP sessions, agents can also call `verify_passport_integrity` (backed by `--db ./passport.db`). Re-running `openpassport import` replaces the database snapshot with `./passport-src` content, while `openpassport export ./passport-src --profile core-public --out bundle.tar.gz` packages the sealed source directory `./passport-src`.

Output:
```
🔒 Verifying cryptographic integrity at: ./passport-src
🎉 [100% PASS] All files verified with SHA-256 hashes and deterministic LF integrity.
```

---

## 💻 CLI Reference

| Command | Arguments & Flags | Description |
|---|---|---|
| `init` | `[dir] [--name <str>] [--originator <str>]` | Scaffolds the 7 layers, `.gitattributes`, and `MASTER-PROMPT.md`. |
| `lint` | `[dir] [--json]` | Audits formatting, CRLF presence, and layer completeness. |
| `build` | `[dir] [--as-of YYYY-MM-DD] [--fix-crlf]` | Normalizes content, computes SHA-256 hashes, and deterministically seals `manifest.json`. |
| `verify` | `[dir \| db] [--db <file>] [--json]` | Read-only verification of cryptographic checksums and LF contract for a directory or `passport.db`. |
| `diff` | `[dir] [--json]` | Shows `modified`, `missing`, `crlf`, and `untracked` drift against `manifest.json`. |
| `export` | `[dir] [--profile <id>] [--out <file.tar.gz>]` | Verifies integrity and packages a deterministic profile bundle (defaults to `core-public`). The archive is byte-reproducible, not authenticated: it carries no publisher signature. |
| `import` | `[dir] [--db <file>]` | Imports a passport directory into a local `passport.db` (SQLite-First). |
| `set` | `[db] --layer <key> (--text <str> \| --file <path>) [--reason <str>] [--author <str>]` | Atomically updates a layer in SQLite, records a revision, re-indexes FTS5, and re-seals `manifestSelfHash`. |
| `history` | `[db] [--limit <n>]` | Lists layer revision history stored in SQLite. |
| `rollback` | `[db] --rev <id> [--author <str>]` | Restores a layer to a prior revision and re-seals `manifest.json`. |
| `render` | `[db] [--profile <id>] [--out <file.md>]` | Compiles the passport from SQLite into a single unified Markdown document (defaults to `full`). |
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
openpassport import ./templates/open-passport-template --db ./passport.db

# 2. Mutate a layer atomically (records revision, updates FTS5, re-seals manifestSelfHash)
openpassport set ./passport.db --layer state --text $'# Current State\nasOf: 2026-12-07\n' --reason "Update cutoff"

# 3. Inspect revision history or rollback
openpassport history ./passport.db --limit 10
openpassport rollback ./passport.db --rev 1

# 4. Compile into a single master document
openpassport render ./passport.db --profile full --out ./PASSPORT.md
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

> Pass `--passport ./templates/open-passport-template` alongside `--db` if you want to sync from a Markdown directory on startup.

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
* **Tools (8) — with MCP Tool Annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) for ChatGPT Apps & Google Connected Apps:**
  * `get_passport_manifest` — Retrieves the cryptographic manifest and metadata (`readOnlyHint: true`).
  * `get_passport_layer` / `get_layer_content` — Reads a canonical layer by key (`layer` or `layer_key`) (`readOnlyHint: true`).
  * `check_claim_evidence` — Queries FTS5-indexed layers and `07-EVIDENCE.md` for claim verification (`readOnlyHint: true`).
  * `resolve_context` — **Fail-Closed** context resolution enforcing the mathematical precedence hierarchy, profile visibility, and optional `query`/`layer_keys` filtering (`readOnlyHint: true`).
  * `verify_passport_integrity` — Audits SHA-256 checksums, `manifestSelfHash`, and LF line endings (`readOnlyHint: true`).
  * `update_passport_layer` — Atomically updates a layer in SQLite, stores a revision, re-indexes FTS5, and re-seals `manifestSelfHash` (`readOnlyHint: false`, `idempotentHint: true`).
  * `render_unified_passport` — Compiles the passport from SQLite into a single master Markdown document (`readOnlyHint: true`).

---

## 🧩 Architecture & Verification

* **Pure-Go Engine (`cmd/openpassport`, `internal/passport`, `internal/store`, `internal/mcp`, `pkg/verify`):** Single-binary CLI, pure-Go SQLite + FTS5 store (`modernc.org/sqlite`, zero CGO, zero Node.js), and native JSON-RPC 2.0 MCP server + OAuth 2.1 / HTTPS remote bridge.
* **Golden Cryptographic Vectors ([`testdata/vectors/`](testdata/vectors/manifest.json)):** Canonical SHA-256 (`hashAlg: "sha256"`) and LF normalization test suite for verifying any external client or verifier implementation.

---

## 🛡️ Security

OpenPassport treats context security as a critical boundary:
* Path traversal attempts (`..`, absolute paths) are rejected at the parser level via canonical `SafeJoin`.
* MCP resolution operates in **fail-closed** mode: missing profiles, invalid manifests, or unsupported `hashAlg` values halt immediately without exposing private context, while `05-GOVERNANCE.md` is preserved ahead of `04-OFFER.md` on `resolve_context`.
* **Integrity vs. Authenticity:** `manifestSelfHash` + `hashAlg` (`sha256`) provide deterministic tamper-evidence; publisher authenticity / post-quantum signatures (e.g., ML-DSA / SLH-DSA) are reserved for a future signing phase (v2.0+) when verifiable originator signatures are required.
* **Secret & PII Isolation:** Never store API keys, OAuth tokens, or raw customer PII inside prompts or public passport layers (`./passport-src` or `passport.db`); store runtime credentials separately with `0600`/DACL-restricted storage.
* For vulnerability reporting, see [SECURITY.md](SECURITY.md).

---

## 📄 License

OpenPassport is open-source software licensed under the **[Apache-2.0 License](LICENSE)**.

Designed and maintained by **[Multiversa Group LLC](https://multiversa.group)**.
