# Edge Log Shipper

A zero-dependency Python project for resilient log streaming to remote syslog collectors. It includes standard-stream and file tailing, RFC 5424 and RFC 3164 Syslog framing, TCP and UDP transport, CWE-117 log injection sanitization, and a disk-backed store-and-forward spool for offline network survivability.

## Visual Walkthrough & Execution Previews

### 1. Store-and-Forward Spool & Backlog Replay
![Store and Forward](docs/assets/edgeshipper_stream_spool.svg)

### 2. CWE-117 Log Injection & BiDi Sanitization
![CWE-117 Sanitizer](docs/assets/edgeshipper_cwe117_sanitizer.svg)

## What's included

- `send` sends a single sanitized log event; `tail` streams a log file or standard input with automatic logrotate / copytruncate handling.
- `spool-status` inspects the local disk queue, and `flush` retransmits backlog messages once network connectivity recovers.
- Configurable capacity limits and byte quotas with safe eviction policies to protect edge storage.
- `purge` explicitly resets pending spool data when clean states are required.
- Robust CWE-117 newline neutralization, control character scrubbing, and BiDi unicode override protection.

## Getting started

Requires Python 3.9 or newer (standard library only, zero external dependencies). From the repository root:

```sh
python3 -m edgeshipper --help
python3 -m edgeshipper send --message "User authentication verified" --upstream 127.0.0.1:514
python3 -m edgeshipper spool-status --json
```

Inspect the [CLI](edgeshipper/cli.py), [transport](edgeshipper/transport.py), [spooler](edgeshipper/spooler.py) and [tests](tests/) for details before configuring a destination.

## Limitations

A successful socket send is not proof that the receiver persisted a log. Queue limits, process failures, network conditions and destination behavior can cause loss or duplication. The transport uses TCP or UDP sockets; it does not by itself provide encrypted transport. Test the complete path and provide appropriate transport protection (such as WireGuard or TLS tunneling) for sensitive logs.

## Tests & CI Verification

The repository includes a comprehensive unit test suite in [tests/](tests/):

```sh
python3 -m unittest discover -s tests -v
```

All 31 test cases pass across Python 3.9 through 3.13 on Ubuntu and macOS in GitHub Actions CI (`.github/workflows/ci.yml`).

## Engineering Standards & Magi Bible 📖

All code, documentation, and operational protocols follow the open-source **Magi AI Engineering Standard**:
- **[MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md):** Contributor & autonomous agent operational rules, code of conduct, and verification criteria.
- **[MAGI_BIBLE.md](MAGI_BIBLE.md):** The Universal Magi Bible establishing Rule 16 commentary ($\ge 25\%$), visual walkthrough previews, fail-closed boundaries, and standard library reliance.

## License

[MIT](LICENSE)
