# ==============================================================================
# Program: models.py
# Programmer: Ethan-da-Tech-Wizard
# Last Modified: November 18, 2026
# Purpose: Data models, schema definitions, and syslog RFC protocol wire encoders
#          implementing RFC 5424 structured logging, RFC 3164 legacy format, and octet-counting framing.
# ==============================================================================
"""
Data models, schema definitions, and syslog RFC protocol encoders for edge-log-shipper.

This module provides data models for representing log messages, serialization formats,
and transport configurations. It implements formatting standards according to:
  - RFC 5424 (The Syslog Protocol - Modern Structured Format)
  - RFC 3164 (The BSD Syslog Protocol - Legacy Traditional Format)
  - RFC 6587 / RFC 5425 (Transmission of Syslog Messages over TCP, Octet-Counting Framing)

Zero external dependencies: Built strictly with Python 3 standard library modules.
"""

from __future__ import annotations

# Only stdlib imports: time/datetime/socket supply the dynamic header fields,
# json + dataclasses handle the on-disk spool representation.
import datetime
import json
import os
import socket
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional, Union

# ==============================================================================
# RFC 5424 / RFC 3164 SYSLOG FACILITY CODES
# Facilities categorize the system subsystem that originated the log event.
# Numerical code mapping adheres strictly to RFC 5424 Section 6.2.1.
# ==============================================================================
# Name -> code lookup. Used for CLI input; accepts the traditional names plus
# the Linux-specific 'security'/'console' aliases for facilities 13 and 14.
FACILITY_MAP: Dict[str, int] = {
    "kern": 0,       # Kernel messages
    "user": 1,       # User-level messages (default for applications)
    "mail": 2,       # Mail system
    "daemon": 3,     # System daemons
    "auth": 4,       # Security/authorization messages
    "syslog": 5,     # Messages generated internally by syslogd
    "lpr": 6,        # Line printer subsystem
    "news": 7,       # Network news subsystem
    "uucp": 8,       # UUCP subsystem
    "cron": 9,       # Clock daemon
    "authpriv": 10,  # Security/authorization messages (private)
    "ftp": 11,       # FTP daemon
    "ntp": 12,       # NTP subsystem
    "security": 13,  # Log audit / security
    "console": 14,   # Log alert / console
    "solaris-cron": 15, # Scheduling daemon
    "local0": 16,    # Locally defined facility 0 (custom apps)
    "local1": 17,    # Locally defined facility 1
    "local2": 18,    # Locally defined facility 2
    "local3": 19,    # Locally defined facility 3
    "local4": 20,    # Locally defined facility 4
    "local5": 21,    # Locally defined facility 5
    "local6": 22,    # Locally defined facility 6
    "local7": 23,    # Locally defined facility 7 (commonly edge/routers)
}

# Reverse facility mapping for human-readable introspection
# Built by inversion; where codes are unique each maps to its single name.
FACILITY_REVERSE_MAP: Dict[int, str] = {v: k for k, v in FACILITY_MAP.items()}

# ==============================================================================
# RFC 5424 / RFC 3164 SYSLOG SEVERITY CODES
# Severities describe the urgency and impact level of the logged condition.
# Numerical code mapping adheres strictly to RFC 5424 Section 6.2.1.
# ==============================================================================
# Several spellings (e.g. 'err'/'error', 'warn'/'warning') map to the same
# code because different tools use different conventions.
SEVERITY_MAP: Dict[str, int] = {
    "emerg": 0,    # System is unusable (panic)
    "emergency": 0,
    "alert": 1,    # Action must be taken immediately
    "crit": 2,     # Critical conditions
    "critical": 2,
    "err": 3,      # Error conditions
    "error": 3,
    "warning": 4,  # Warning conditions
    "warn": 4,
    "notice": 5,   # Normal but significant condition
    "info": 6,     # Informational messages
    "informational": 6,
    "debug": 7,    # Debug-level messages
}

# Reverse severity mapping
# Written out by hand (not inverted) so each code maps to its canonical short
# name rather than whichever alias happens to come last in SEVERITY_MAP.
SEVERITY_REVERSE_MAP: Dict[int, str] = {
    0: "emerg",
    1: "alert",
    2: "crit",
    3: "err",
    4: "warning",
    5: "notice",
    6: "info",
    7: "debug",
}


def parse_facility(val: Union[str, int]) -> int:
    """
    Parse a facility string or integer into its RFC 5424 integer representation.

    Parameters:
        val: Facility name (e.g. 'local0', 'daemon') or integer code (0..23).

    Returns:
        Integer facility code in range [0, 23].

    Raises:
        ValueError: If facility name or number is unrecognized/out-of-bounds.
    """
    # Integers are range-checked directly. bool is an int subclass, so
    # True/False would pass as 1/0; callers are not expected to pass them.
    if isinstance(val, int):
        if 0 <= val <= 23:
            return val
        raise ValueError(f"Syslog facility code {val} out of bounds (must be 0-23)")
    # Normalize so ' Local0 ' and 'LOCAL0' behave the same as 'local0'.
    # Numeric strings (e.g. from argparse) are accepted too.
    norm = str(val).strip().lower()
    if norm.isdigit():
        code = int(norm)
        if 0 <= code <= 23:
            return code
        raise ValueError(f"Syslog facility code {code} out of bounds (must be 0-23)")
    if norm in FACILITY_MAP:
        return FACILITY_MAP[norm]
    raise ValueError(f"Unknown syslog facility name '{val}'. Valid: {list(FACILITY_MAP.keys())}")


def parse_severity(val: Union[str, int]) -> int:
    """
    Parse a severity string or integer into its RFC 5424 integer representation.

    Parameters:
        val: Severity name (e.g. 'err', 'warning', 'info') or integer code (0..7).

    Returns:
        Integer severity code in range [0, 7].

    Raises:
        ValueError: If severity name or number is unrecognized/out-of-bounds.
    """
    if isinstance(val, int):
        if 0 <= val <= 7:
            return val
        raise ValueError(f"Syslog severity code {val} out of bounds (must be 0-7)")
    norm = str(val).strip().lower()
    if norm.isdigit():
        code = int(norm)
        if 0 <= code <= 7:
            return code
        raise ValueError(f"Syslog severity code {code} out of bounds (must be 0-7)")
    if norm in SEVERITY_MAP:
        return SEVERITY_MAP[norm]
    raise ValueError(f"Unknown syslog severity name '{val}'. Valid: {list(SEVERITY_MAP.keys())}")


@dataclass
# Step 1: Canonical log message data model with automatic priority calculation
class LogMessage:
    """
    Represents an atomic, structured log record ready for formatting and transmission.

    Attributes:
        message: The actual textual body of the log message.
        facility: Syslog facility integer (0-23). Defaults to 1 (user).
        severity: Syslog severity integer (0-7). Defaults to 6 (info).
        timestamp: Unix epoch timestamp in seconds. Defaults to current time.
        hostname: FQDN or short hostname of the emitting node. Defaults to system hostname.
        app_name: Program or component emitting the record. Defaults to 'edgeshipper'.
        procid: Process ID emitting the log. Defaults to current PID.
        msgid: Protocol message identifier (e.g. event type). Defaults to NILVALUE ('-').
        structured_data: RFC 5424 structured data string. Defaults to NILVALUE ('-').
    """
    message: str
    facility: int = 1
    severity: int = 6
    timestamp: Optional[float] = None
    hostname: Optional[str] = None
    app_name: str = "edgeshipper"
    procid: Optional[str] = None
    msgid: str = "-"
    structured_data: str = "-"

    def __post_init__(self) -> None:
        """
        Fill in default dynamic environment values if left unpopulated.
        Ensures timestamps and host identities are deterministically initialized.
        """
        if self.timestamp is None:
            # Timestamp is captured at construction time (not at send time) so a spooled
            # message keeps the moment the event actually happened across retries.
            self.timestamp = time.time()
        if self.hostname is None:
            try:
                # gethostname can fail in stripped-down containers; fall back to a fixed name
                # rather than losing the log record.
                self.hostname = socket.gethostname()
            except Exception:
                self.hostname = "localhost"
        if self.procid is None:
            # Stored as a string because the RFC 5424 PROCID field is free text.
            self.procid = str(os.getpid())

    def calculate_pri(self) -> int:
        """
        Calculate the Syslog Priority value (PRI).
        Per RFC 5424 Section 6.2.1:
            PRI = (Facility * 8) + Severity
        
        Example:
            Facility 1 (user) * 8 + Severity 6 (info) = 8 + 6 = 14.
            Enclosed in wire format as: <14>
        """
        # Facility occupies the upper bits and severity the low 3 bits (0-7), hence *8.
        return (self.facility * 8) + self.severity

    # Step 2: Encode message according to RFC 5424 modern structured syslog specification
    def format_rfc5424(self) -> str:
        """
        Encode the message according to modern RFC 5424 syslog specification.

        Wire format structure:
            <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG

        Components:
            - PRI: Calculated priority enclosed in angle brackets.
            - VERSION: Syslog protocol version ('1' for RFC 5424).
            - TIMESTAMP: ISO-8601 / RFC 3339 formatted UTC timestamp with microsecond
                         resolution (e.g., 2026-11-08T07:45:00.123456Z).
            - HOSTNAME: Identifier for the originating machine (max 255 chars).
            - APP-NAME: Identifier for application or agent (max 48 chars).
            - PROCID: Process identification string (e.g., PID or container ID).
            - MSGID: Classification of message (e.g. ID47 or NILVALUE '-').
            - STRUCTURED-DATA: Bracketed structured fields or NILVALUE '-'.
            - MSG: The payload message content.
        """
        pri = self.calculate_pri()
        version = "1"

        # Format timestamp to ISO 8601 UTC with microsecond precision:
        # Example: 2026-11-08T07:45:00.123456+00:00 or with trailing Z
        # RFC 5424 requires an unambiguous timestamp; always render in UTC with a
        # literal 'Z' so collectors never have to guess the sender's timezone.
        dt = datetime.datetime.fromtimestamp(self.timestamp or time.time(), tz=datetime.timezone.utc)
        iso_ts = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        # Sanitize metadata fields to avoid whitespace/control delimiters breaking RFC parser
        # Header fields are space-delimited, so embedded spaces, newlines, or NUL bytes
        # would shift fields or forge log lines (CWE-117); replace with '_' and truncate
        # to the RFC length limits (HOSTNAME 255, APP-NAME 48, PROCID 128, MSGID 32).
        def _clean_hdr(val: Optional[str], default: str, limit: int) -> str:
            text = (val or default).replace("\r", "_").replace("\n", "_").replace("\x00", "_").replace(" ", "_")
            return text[:limit]

        host = _clean_hdr(self.hostname, "-", 255)
        app = _clean_hdr(self.app_name, "-", 48)
        pid = _clean_hdr(self.procid, "-", 128)
        mid = _clean_hdr(self.msgid, "-", 32)
        sd = (self.structured_data or "-").replace("\r", "_").replace("\n", "_").replace("\x00", "_")

        # Assemble RFC 5424 header and payload
        # The MSG part is optional in RFC 5424, so an empty message omits the
        # trailing space+body entirely.
        header = f"<{pri}>{version} {iso_ts} {host} {app} {pid} {mid} {sd}"
        if self.message:
            return f"{header} {self.message}"
        return header

    # Step 3: Encode message according to RFC 3164 legacy BSD syslog specification
    def format_rfc3164(self) -> str:
        """
        Encode the message according to legacy RFC 3164 (BSD syslog) specification.

        Wire format structure:
            <PRI>Mmm dd hh:mm:ss HOSTNAME TAG[PID]: MSG

        Notice that RFC 3164 BSD timestamp requires space-padded single-digit days
        (e.g. 'Oct  5' instead of 'Oct 05') and lacks timezone offsets.
        """
        pri = self.calculate_pri()
        # RFC 3164 has no timezone field, so the timestamp is rendered in the
        # sender's local time, which is what BSD syslog receivers expect.
        dt = datetime.datetime.fromtimestamp(self.timestamp or time.time())
        
        # Format BSD style date: 'Mmm dd hh:mm:ss' with space-padding for days < 10
        month_abbr = dt.strftime("%b")
        day_str = f"{dt.day:2d}" # 2-character space-padded day
        time_str = dt.strftime("%H:%M:%S")
        bsd_ts = f"{month_abbr} {day_str} {time_str}"

        host = (self.hostname or "localhost").replace("\r", "_").replace("\n", "_").replace("\x00", "_").replace(" ", "_")
        app = (self.app_name or "edgeshipper").replace("\r", "_").replace("\n", "_").replace("\x00", "_").replace(" ", "_")
        clean_pid = (self.procid or "").replace("\r", "_").replace("\n", "_").replace("\x00", "_").replace(" ", "_")
        pid_suffix = f"[{clean_pid}]" if clean_pid else ""

        return f"<{pri}>{bsd_ts} {host} {app}{pid_suffix}: {self.message}"

    def to_wire_bytes(self, format_type: str = "rfc5424", framing: str = "octet") -> bytes:
        """
        Serialize log record to raw bytes ready for socket transmission.

        Parameters:
            format_type: 'rfc5424' (modern) or 'rfc3164' (legacy BSD).
            framing:
                - 'octet': RFC 6587 Octet Counting. Prepends byte count and space.
                           Example: b"124 <14>1 2026-11-08T... msg"
                           Ensures robust stream boundary detection across TCP buffers.
                - 'newline': Non-transparent framing appending trailing newline (\\n).
                           Example: b"<14>1 2026-11-08T... msg\\n"

        Returns:
            Encoded bytes formatted according to the requested standard.
        """
        if format_type.lower() == "rfc3164":
            text = self.format_rfc3164()
        else:
            text = self.format_rfc5424()

        # Encode first so the octet count is measured in bytes, not characters
        # (multi-byte UTF-8 would otherwise make the prefix wrong). 'replace' avoids
        # raising on lone surrogates.
        payload_bytes = text.encode("utf-8", errors="replace")

        if framing.lower() == "octet":
            # RFC 6587 Section 3.4.1: Octet Counting
            # Structure: MSG-LEN SP MSG
            # MSG-LEN is the exact length of the message payload in octets (bytes)
            length_prefix = f"{len(payload_bytes)} ".encode("ascii")
            return length_prefix + payload_bytes
        else:
            # Non-transparent framing with newline delimiter
            # Avoid doubling the terminator if the message body already ends in one.
            if not payload_bytes.endswith(b"\n"):
                return payload_bytes + b"\n"
            return payload_bytes

    def to_dict(self) -> Dict[str, Any]:
        """Convert log record to dictionary for local JSON spooling serialization."""
        # asdict recurses into nested dataclasses; all fields are JSON-safe primitives.
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> LogMessage:
        """Hydrate a LogMessage instance from serialized dictionary."""
        return cls(
            # Use .get with defaults so spool files written by older versions (missing
            # newer fields) still load instead of crashing the replay.
            message=data.get("message", ""),
            facility=data.get("facility", 1),
            severity=data.get("severity", 6),
            timestamp=data.get("timestamp"),
            hostname=data.get("hostname"),
            app_name=data.get("app_name", "edgeshipper"),
            procid=data.get("procid"),
            msgid=data.get("msgid", "-"),
            structured_data=data.get("structured_data", "-"),
        )


@dataclass
class SpoolEntry:
    """
    Represents a queued log entry persisted on disk in the store-and-forward spooler.

    Attributes:
        id: Unique identifier for tracking and atomic queue acknowledgment.
        created_at: Epoch timestamp when the entry entered the spool queue.
        log_message: The encapsulated LogMessage object.
        attempts: Number of unsuccessful transmission attempts.
    """
    id: str
    created_at: float
    log_message: LogMessage
    attempts: int = 0

    def to_json(self) -> str:
        """Serialize spool record to compact JSON string."""
        return json.dumps({
            "id": self.id,
            "created_at": self.created_at,
            "attempts": self.attempts,
            "log_message": self.log_message.to_dict(),
        })

    @classmethod
    def from_json(cls, json_str: str) -> SpoolEntry:
        """Parse serialized JSON string into a SpoolEntry."""
        # Required keys (id, created_at, log_message) raise KeyError if missing; the
        # spooler treats that as a corrupt record.
        data = json.loads(json_str)
        return cls(
            id=data["id"],
            created_at=data["created_at"],
            attempts=data.get("attempts", 0),
            log_message=LogMessage.from_dict(data["log_message"]),
        )


@dataclass
class ShipperConfig:
    """
    Global operational configuration for the edge log shipping daemon.

    Attributes:
        target_host: Upstream syslog receiver IP or hostname (e.g. WireGuard mesh node).
        target_port: Upstream destination port (default 514 for syslog).
        protocol: Transport layer protocol ('tcp' or 'udp').
        syslog_format: Syslog encoding specification ('rfc5424' or 'rfc3164').
        framing: Stream boundary framing for TCP ('octet' or 'newline').
        spool_dir: Local filesystem directory for storing store-and-forward spool buffer.
        max_spool_bytes: Hard upper limit on disk consumption for the spool queue.
        max_spool_entries: Maximum number of backlog messages retained in spool.
        connect_timeout: Network socket connection timeout in seconds.
        send_timeout: Network socket write timeout in seconds.
        reconnect_backoff_initial: Starting backoff delay in seconds upon disconnect.
        reconnect_backoff_max: Maximum backoff delay ceiling in seconds.
        reconnect_backoff_multiplier: Geometric multiplier for exponential backoff.
        sanitize: Whether to scrub log injection attacks (CWE-117) and ANSI escapes.
        app_name: Default app-name identifier embedded in syslog headers.
        facility: Default syslog facility code (0..23).
        severity: Default syslog severity code (0..7).
    """
    target_host: str = "127.0.0.1"
    target_port: int = 514
    protocol: str = "tcp"
    syslog_format: str = "rfc5424"
    framing: str = "octet"
    spool_dir: str = "/tmp/edgeshipper_spool"
    # Spool limits protect small edge devices from filling their disk during a
    # long upstream outage; the spooler enforces them with drop-oldest.
    max_spool_bytes: int = 50 * 1024 * 1024  # 50 MB disk cap
    max_spool_entries: int = 100_000
    connect_timeout: float = 3.0
    send_timeout: float = 5.0
    reconnect_backoff_initial: float = 1.0
    reconnect_backoff_max: float = 30.0
    reconnect_backoff_multiplier: float = 2.0
    sanitize: bool = True
    app_name: str = "edgeshipper"
    facility: int = 1
    severity: int = 6

    def __post_init__(self) -> None:
        """Validate protocol and framing options upon instantiation."""
        self.protocol = self.protocol.lower()
        if self.protocol not in ("tcp", "udp"):
            raise ValueError(f"Unsupported transport protocol '{self.protocol}'. Must be 'tcp' or 'udp'.")

        self.syslog_format = self.syslog_format.lower()
        if self.syslog_format not in ("rfc5424", "rfc3164"):
            raise ValueError(f"Unsupported syslog format '{self.syslog_format}'. Must be 'rfc5424' or 'rfc3164'.")

        self.framing = self.framing.lower()
        if self.framing not in ("octet", "newline"):
            raise ValueError(f"Unsupported stream framing '{self.framing}'. Must be 'octet' or 'newline'.")

        if not isinstance(self.target_port, int) or not (1 <= self.target_port <= 65535):
            raise ValueError(f"Invalid target_port {self.target_port!r}. Must be an integer in 1..65535.")

        if self.connect_timeout <= 0 or self.send_timeout <= 0:
            raise ValueError("connect_timeout and send_timeout must be strictly positive.")

        if self.max_spool_bytes <= 0 or self.max_spool_entries <= 0:
            raise ValueError("max_spool_bytes and max_spool_entries must be strictly positive.")
