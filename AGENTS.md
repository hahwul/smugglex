# Agent Instructions for smugglex

## Project Overview

smugglex is Rust-powered HTTP Request Smuggling Scanner. It's designed for security testing and penetration testing to detect various types of HTTP request smuggling vulnerabilities.

### Purpose
- Identify HTTP request smuggling vulnerabilities in web applications and proxies
- Test for CL.TE, TE.CL, TE.TE, H2C, and H2 smuggling attack vectors
- Test opt-in CL.0, 0.CL, parser-discrepancy, and HTTP/2 downgrade vectors
- Support security researchers and penetration testers in authorized testing

## Project Architecture

### Core Components

1. **src/main.rs** - Entry point and orchestration
   - CLI argument parsing
   - URL processing (command line and stdin pipeline)
   - Scan workflow coordination
   - Progress reporting and result output

2. **src/cli.rs** - Command-line interface definition
   - Uses `clap` for argument parsing
   - Defines all CLI options and flags
   - Documentation for each parameter

3. **src/scanner.rs** - Vulnerability scanning logic
   - Contains core vulnerability detection algorithms
   - Timing-based detection (TIMING_MULTIPLIER, MIN_DELAY_MS)
   - Progress tracking during scans
   - Export functionality for vulnerable payloads
   - `scanner/session.rs`: what the checks of one target share (baseline, confirmed direction, block detection)

4. **src/payloads/** - Attack payload generation, split by attack family
   - `get_cl_te_payloads()` - CL.TE attack payloads
   - `get_te_cl_payloads()` - TE.CL attack payloads
   - `get_te_te_payloads()` - TE.TE obfuscation payloads
   - `get_h2c_payloads()` - HTTP/2 Cleartext smuggling payloads
   - `get_h2_payloads()` - HTTP/2 protocol smuggling payloads

5. **src/http.rs** - HTTP/1.1 communication layer
   - Raw socket communication (TCP and TLS)
   - Request sending and response parsing
   - HTTP and HTTPS proxy tunneling, timeout handling

6. **src/http2.rs** - HTTP/2 protocol probes and downgrade detection

7. **src/h2c.rs** - h2c upgrade check: follows a 101 into the HTTP/2 connection and proves the tunnel

8. **src/desync.rs** and **src/parser.rs** - Same-connection CL.0/0.CL probes and differential parser checks
   - `parser/headers.rs`: masked-header comparison (V-H / H-V), needs no timeouts
   - `desync/zero_cl.rs`: the 0.CL check, looks for back-ends that answer before they read the body

9. **src/raw_request.rs** - Parsing captured request templates

10. **src/output.rs** - Human and machine-readable result output

11. **src/fingerprint.rs** - Proxy/server fingerprinting and check ordering

12. **src/exploit/** - Optional follow-up exploit probes

13. **src/model.rs** - Data structures
   - `CheckResult` - Individual vulnerability check results
   - `ScanResults` - Overall scan results container

14. **src/error.rs** - Error handling
   - Custom `SmugglexError` enum
   - Replaces generic `Box<dyn Error>` for better error types

15. **src/utils.rs** - Utility functions
   - Logging functions with color support
   - Cookie fetching functionality
   - Payload export functionality

## Key Attack Types

### CL.TE (Content-Length vs Transfer-Encoding)
Front-end uses Content-Length, back-end uses Transfer-Encoding. The mismatch causes desynchronization.

### TE.CL (Transfer-Encoding vs Content-Length)
Front-end uses Transfer-Encoding, back-end uses Content-Length. Remaining data in buffer causes issues.

### TE.TE (Transfer-Encoding Obfuscation)
Both servers support Transfer-Encoding but one can be tricked with obfuscation (30+ variations).

### H2C (HTTP/2 Cleartext Smuggling)
Exploits front-ends that forward `Upgrade: h2c`. Six upgrade variants (ten with `--thorough`); a finding requires an HTTP/2 answer inside the tunnel.

### H2 (HTTP/2 Protocol Smuggling)
Exploits HTTP/2 protocol-level features during protocol translation with 25+ attack vectors.

## Coding Standards

### Rust Best Practices
- Minimum supported Rust version: 1.88 (declared by `rust-version` in `Cargo.toml`)
- Use explicit error types (SmugglexError) instead of generic errors
- Leverage `async/await` with `tokio` for concurrent operations
- Apply `rustfmt` for consistent formatting
- Address all `clippy` warnings
- Write descriptive function and variable names

### Code Organization
- Keep functions focused and single-purpose
- Extract common patterns into helper functions
- Avoid code duplication, especially in payload generation
- Use const for detection thresholds and configuration values

### Error Handling
- Use `Result<T>` with custom error types
- Propagate errors with `?` operator
- Provide meaningful error messages
- Handle network timeouts gracefully

### Testing
- Write tests in the `tests/` directory
- Test critical detection logic
- Mock network responses where appropriate
- Test edge cases in payload generation

## Dependencies

Key dependencies and their purposes:
- **clap** (4.6.1) - CLI argument parsing with derive macros
- **tokio** (1.52.3) - Async runtime
- **colored** (3.0.0) - Terminal color output
- **indicatif** (0.18.3) - Progress bars and spinners
- **url** (2.5.8) - URL parsing and validation
- **serde/serde_json** (1.0) - Serialization for JSON output
- **tokio-rustls** (0.26) - TLS support for HTTPS
- **rustls** (0.23) - TLS configuration and re-exported PKI types
- **webpki-roots** (1.0) - Web PKI trust roots
- **chrono** (0.4) - Timestamp handling
- **futures** (0.3) - Concurrent baseline request coordination

## Development Guidelines

### Adding New Attack Types
1. Add payload generation in the appropriate module under `src/payloads/`
2. Register the check name in `src/cli.rs`
3. Implement detection logic in `src/scanner.rs`, `src/desync.rs`, `src/parser.rs`, or `src/http2.rs` as appropriate
4. Add check dispatch to `src/main.rs`
5. Update README.md with attack description
6. Add tests for new payloads

### Adding New Features
1. Define CLI arguments in `cli.rs` if needed
2. Implement core logic in appropriate module
3. Integrate with main scanning workflow
4. Add error handling for new failure modes
5. Update help text and documentation
6. Write tests for new functionality

### Modifying Payloads
- Payload functions are in `src/payloads/`
- Most payload families return `Vec<String>`; byte-preserving families return `Vec<Vec<u8>>`
- Use helper functions to avoid duplication
- Include comments explaining obfuscation techniques
- Reference research papers or blogs when applicable

### Performance Considerations
- Use async operations for network I/O
- Implement timeout handling for all network requests
- Consider progress reporting for long-running operations
- Avoid blocking operations in async contexts

## Security Considerations

### Responsible Use
- Tool is for authorized testing only
- Include warnings about legal and ethical use
- Never test systems without permission
- Log activities appropriately

### Input Validation
- Validate and sanitize all user inputs
- Check URL formats before processing
- Validate custom headers format
- Handle malformed responses gracefully

### Output Safety
- Sanitize sensitive data in logs (if any)
- Be careful with verbose output containing full requests
- JSON output should be properly escaped

## Common Patterns

### Adding a New CLI Option
```rust
/// Description of the option
#[arg(long = "option-name")]
pub option_name: Option<String>,
```

### Machine-Readable / AI-Friendly Output
- Use `OutputFormat` (already supports `Json` via `-f json` / `--json`).
- When emitting JSON, **never write anything except the JSON document to stdout**.
  - Use the existing `is_machine()` / `set_machine(true)` helpers (or `cli.effective_format().is_json()`).
  - All human logs must go to stderr or be suppressed.
- **Exit codes are part of the contract**:
  - `0` = scans completed, no vulnerabilities found across all targets
  - `1` = at least one vulnerability found (use for agent branching / CI)
  - `2` = no vulnerabilities found, but a usage, input, scan or write error, or a target that blocked its scan
- For batch scans (multiple URLs or stdin), collect results first and emit a single top-level JSON document (either a bare array or an envelope with `results` + `summary`).
- The `ScanResults` / `CheckResult` models already contain rich `detection_signals`, `confidence`, `diagnostics`, and raw `payload` — ideal for LLMs to reason about findings.

Example CLI addition for shorthand:
```rust
#[arg(long = "json", action = clap::ArgAction::SetTrue)]
pub json: bool,
```

### Creating Attack Payloads
```rust
pub fn get_attack_payloads(
    path: &str,
    host: &str,
    method: &str,
    custom_headers: &[String],
    cookies: &[String],
) -> Vec<String> {
    let mut payloads = Vec::new();
    // Generate payloads
    payloads
}
```

### Running a Check
```rust
let result = run_checks_for_type_in_session(CheckParams {
    pb: &pb,
    check_name: "CHECK_NAME",
    host,
    port,
    path,
    attack_requests: payloads,
    timeout,
    verbose,
    use_tls,
    export_dir: cli.export_dir.as_deref(),
    current_check,
    total_checks,
    delay,
    baseline_count,
}, &mut session).await?; // one ScanSession per target
```

## Building and Testing

### Build Commands
```bash
# Development build
cargo build

# Release build
cargo build --release

# Install locally
cargo install --path .
```

### Testing Commands
```bash
# Run all tests
cargo test

# Run tests with output
cargo test -- --nocapture

# Run specific test
cargo test test_name
```

### Code Quality
```bash
# Format code
cargo fmt

# Run clippy
cargo clippy

# Run clippy with all checks
cargo clippy -- -D warnings
```

## Important Notes

1. **Timing-Based Detection**: The tool uses timing differences to detect vulnerabilities. `TIMING_MULTIPLIER` and `MIN_DELAY_MS` constants control sensitivity.

2. **Pipeline Support**: The tool supports reading URLs from stdin, enabling pipeline usage with other tools.

3. **Exit First Mode**: The `--exit-first` flag stops scanning after finding the first vulnerability, useful for quick checks.

4. **Payload Export**: When vulnerabilities are found, raw HTTP payloads can be exported for further analysis and exploitation.

5. **Virtual Host Testing**: The `--vhost` flag allows testing different virtual hosts on the same IP address.

6. **Cookie Support**: The `--cookies` flag automatically fetches and includes cookies in subsequent requests.

## Contributing

When contributing to smugglex:
- Follow the existing code style and patterns
- Write clear commit messages
- Add tests for new functionality
- Update documentation (README, help text, etc.)
- Ensure all tests pass and clippy is satisfied
- Consider security implications of changes
