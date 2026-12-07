# Contributing to OpenPassport

Thank you for contributing to OpenPassport! We welcome pull requests, bug reports, and architectural feedback.

## Development Workflow

### Prerequisites
- **Go**: 1.26+ (tested on Go 1.27; pure-Go SQLite via `modernc.org/sqlite` builds with `CGO_ENABLED=0`, while `go test -race ./...` on Linux requires `CGO_ENABLED=1` and a C compiler such as `gcc` or `clang`)

### Building and Testing

1. **Go CLI, Store, MCP & Verifier:**
   ```bash
   go vet ./...
   go test -race ./...
   go build ./cmd/openpassport
   ```

2. **Verifying Canonical Templates:**
   ```bash
   go run ./cmd/openpassport verify templates/open-passport-template
   ```

## Ground Rules

- **Deterministic Builds**: Every file hash must use LF line endings and UTF-8 encoding.
- **Fail-Closed MCP**: MCP endpoints must reject missing or unverified context profiles.
- **Security First**: Path traversal (`..`) is strictly prohibited in file entries and bundle extraction.
- **License**: All contributions fall under the [Apache-2.0 License](LICENSE).
