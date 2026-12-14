# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.2] - 2026-12-14

### Added
- **MCP Tool Annotations (`internal/mcp`):** Added `ToolAnnotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) across all 8 canonical MCP tools (`readOnlyHint: true` on the 7 read/verification tools; `readOnlyHint: false, idempotentHint: true` on `update_passport_layer`) to align `openpassport` `v1.4.2` with `multiversa-core`, ChatGPT Apps, and Google Connected Apps.
- **Documentation & Version Alignment:** Updated `ServerVersion` to `1.4.2` and documented MCP tool annotations in `README.md`.

## [1.4.0] - 2026-12-10

### Added
- **Crypto-Agility (`hashAlg`):** Added explicit `hashAlg` field support in `PassportManifest` and `testdata/vectors/manifest.json` (`sha256`), with fail-closed validation in `VerifyPassport` rejecting conflicting or unsupported hash algorithms.
- **Documentation & Templates:** Translated `openpassport-banner.svg` to English, clarified Integrity (`hashAlg` + `manifestSelfHash`) vs. Authenticity / post-quantum signatures (`ML-DSA / SLH-DSA`, deferred to `v2.0+`), and updated `templates/open-passport-template/06-CURRENT-STATE.md` with `asOf` operational fields.

### Changed
- **Fail-Closed `resolve_context`:** Always preserves `05-GOVERNANCE.md` ahead of `04-OFFER.md` during `query` filtering when permitted by the active profile, rejects invalid `layer_keys`, and exposes `asOf` cutoff metadata.
- **OAuth 2.1, CLI & SQLite Hardening:** Exact `issuer` validation, `S256` PKCE requirement in discovery metadata, `WWW-Authenticate` `resource_metadata` probing, Windows DACL-restricted credential temp files, non-blocking credential locks, URI `?` query rejection, and `--read-only` startup guards.

## [1.3.0] - 2026-12-03

### Added
- **SQLite-First Transactional Engine (`internal/store`):** Added `passport_revisions` table, atomic `UpdateLayer` (LF normalization, SHA-256 re-hash, FTS5 re-index, and deterministic `manifestSelfHash` re-seal in a single transaction), `ListRevisions`, `RollbackRevision`, and `RenderUnifiedMarkdown`.
- **MCP Mutation & Unified Render Tools (`internal/mcp`):** Added `update_passport_layer` and `render_unified_passport` tools.
- **CLI Commands (`cmd/openpassport`):** Added `import`, `set`, `history`, `rollback`, and `render` subcommands for managing `passport.db` directly without editing loose Markdown files.

## [1.2.0] - 2026-12-03

### Added
- SQLite FTS5 full-text indexing (`passport_fts` with BM25 + snippet extraction) in `internal/store` (`SQLiteStore.Search` and `DirStore.Search` fallback).
- `openpassport diff [dir]` CLI command (`internal/passport/diff.go`) to inspect `modified`, `missing`, `crlf`, and `untracked` drift against `manifest.json` before building.
- `RemoteBridge` support for `text/event-stream` (SSE) responses, `Mcp-Session-Id` propagation, transient `502/503/504` retries with backoff, and explicit `401 Unauthorized` diagnostics.

### Changed
- Aligned `internal/mcp` tool schemas (`layer` / `layer_key`, `query` / `intent` / `layer_keys`, and FTS5-backed `check_claim_evidence`) with MultiversaOS Cloud MCP.
- Injected build `Version` into MCP `serverInfo.version` via `NewServerWithVersion`.

## [1.1.0] - 2026-12-02

### Added
- Native Go + SQLite MCP server (`openpassport mcp`) using pure-Go `modernc.org/sqlite` (zero CGO, zero Node.js runtime).
- `internal/store` (`SQLiteStore` and `DirStore`) with `SafeJoin` path-traversal protection and SHA-256 integrity verification.
- `internal/mcp` JSON-RPC 2.0 `stdio` server with full parity (10 resources and 6 tools, including Fail-Closed `resolve_context`).
- `RemoteBridge` (`--remote` / `--token`) for bridging stdio desktop clients to Streamable HTTP MCP endpoints.

## [1.0.0] - 2026-11-05

### Added
- Standardized canonical specification in `docs/SPEC.md`.
- Cryptographic verification test suite with cross-language golden vectors (`testdata/vectors/`).
- Package `pkg/verify` exposing public C1 verification API with strict tamper detection.
- Path traversal hardening with canonical `SafeJoin` in export and verification.
- Deterministic archive builder (`export`) with zeroed timestamps, canonical modes, and sorted file entries.
- Automated multi-platform CI matrix (Linux, macOS, Windows) and provenance-attested release workflow.
- Private security reporting policy (`SECURITY.md`) and Apache-2.0 licensing across all packages.

### Changed
- Standardized hash contract: UTF-8 raw bytes, LF line endings, 64-zero placeholder for `manifest.json`.
- Fail-closed security architecture across MCP server (`@multiversa/mcp-passport`).
- Replaced monolithic `core.go` with modular implementations (`init.go`, `lint.go`, `build.go`, `verify.go`, `export.go`).
- Upgraded dependencies and patched transient Zod memory exhaustion vulnerability (GHSA-mrhx-c7xc-m3w5).

### Deprecated
- Contract V0 and legacy manifest schemas (`pkg/schema`).

## [0.1.1] - 2026-10-28

### Fixed
- Fixed PNPM workspace configuration for building `@multiversa/mcp-passport`.

## [0.1.0] - 2026-10-27

### Added
- Initial OpenPassport engine and CLI compiler in Go.
- Zero-dependency TypeScript runtime (`@multiversa/passport-core`).
- Model Context Protocol server (`@multiversa/mcp-passport`).
- Starter template with 7 canonical context layers (`templates/open-passport-template`).
