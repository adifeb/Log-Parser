#!/usr/bin/env python3
"""
Production-ready Apache Combined Log Format parser with security hardening.

Designed to safely parse logs that may contain malicious payloads, extremely
long lines, or injection attempts. Features streaming support for large files.

Example usage:
    # CLI
    python log_parser.py /var/log/apache/access.log > output.json

    # As module
    from log_parser import parse_file
    entries = parse_file('/var/log/apache/access.log')
"""

import re
import sys
import json
import logging
import argparse
from datetime import datetime
from typing import Optional, Dict, Generator, TextIO, List
from pathlib import Path


# ============================================================================
# SECTION 1: CONSTANTS AND CONFIGURATION
# ============================================================================

MAX_LINE_LENGTH = 10240  # 10KB maximum line length
MAX_FIELD_LENGTH = 8192  # Maximum length for individual fields

# Apache Combined Log Format pattern
# Format: %h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"
# Example: 192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234 "https://example.com" "Mozilla/5.0"
LOG_PATTERN = re.compile(
    r'^'
    r'(?P<ip>\S+)\s+'                          # IP address
    r'(?P<identity>\S+)\s+'                    # Identity (usually -)
    r'(?P<user>\S+)\s+'                        # User (usually -)
    r'\[(?P<timestamp>[^\]]+)\]\s+'           # Timestamp [10/Jan/2025:13:55:36 +0000]
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+'      # Request line (with escaped quotes)
    r'(?P<status>\d+)\s+'                      # Status code
    r'(?P<size>\S+)\s*'                        # Size in bytes (may be -)
    r'(?:"(?P<referrer>(?:[^"\\]|\\.)*)")?\s*'  # Referrer (optional)
    r'(?:"(?P<user_agent>(?:[^"\\]|\\.)*)")?'   # User agent (optional)
    r'\s*$'
)

# Control characters that should be removed/escaped
CONTROL_CHARS = re.compile(r'[\x00-\x1f\x7f-\x9f]')


# ============================================================================
# SECTION 2: VALIDATION FUNCTIONS
# ============================================================================

def validate_line_length(line: str, max_length: int = MAX_LINE_LENGTH) -> bool:
    """
    Validate that a line does not exceed maximum allowed length.

    Args:
        line: The log line to validate
        max_length: Maximum allowed length in bytes

    Returns:
        True if line is within limits, False otherwise
    """
    return len(line.encode('utf-8', errors='ignore')) <= max_length


def validate_ip(ip: str) -> bool:
    """
    Basic IP address validation (IPv4 or IPv6).

    Args:
        ip: IP address string to validate

    Returns:
        True if IP appears valid, False otherwise
    """
    if not ip or ip == '-':
        return True

    # Basic IPv4 validation
    ipv4_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
    if ipv4_pattern.match(ip):
        parts = ip.split('.')
        return all(0 <= int(part) <= 255 for part in parts)

    # Basic IPv6 validation (simplified)
    ipv6_pattern = re.compile(r'^[0-9a-fA-F:]+$')
    if ipv6_pattern.match(ip) and '::' in ip or ip.count(':') >= 2:
        return True

    # Could be a hostname, allow it
    return True


def sanitize_field(value: str, field_type: str = 'string') -> str:
    """
    Sanitize a field value to prevent injection attacks.

    Removes control characters, null bytes, and handles special cases.

    Args:
        value: The field value to sanitize
        field_type: Type of field ('string', 'int', 'path', etc.)

    Returns:
        Sanitized string value
    """
    if not value or value == '-':
        return value

    # Limit field length to prevent memory issues
    if len(value) > MAX_FIELD_LENGTH:
        value = value[:MAX_FIELD_LENGTH]

    # Remove control characters (including \r, \n, \t, \0)
    # These could be used for log injection attacks
    value = CONTROL_CHARS.sub('', value)

    # Handle special characters that could break JSON
    # Python's json.dumps will handle escaping, but we pre-clean anyway
    value = value.replace('\0', '')  # Null bytes

    return value.strip()


def parse_timestamp(timestamp_str: str) -> Optional[str]:
    """
    Parse Apache timestamp to ISO 8601 format.

    Args:
        timestamp_str: Timestamp string like "10/Jan/2025:13:55:36 +0000"

    Returns:
        ISO 8601 formatted timestamp or None if parsing fails
    """
    try:
        # Apache format: 10/Jan/2025:13:55:36 +0000
        dt = datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
        return dt.isoformat()
    except (ValueError, AttributeError):
        # Try without timezone
        try:
            dt = datetime.strptime(timestamp_str[:20], '%d/%b/%Y:%H:%M:%S')
            return dt.isoformat()
        except (ValueError, AttributeError):
            logging.debug(f"Failed to parse timestamp: {timestamp_str[:50]}")
            return None


# ============================================================================
# SECTION 3: CORE PARSER FUNCTIONS
# ============================================================================

def parse_request_line(request: str) -> Dict[str, Optional[str]]:
    """
    Parse HTTP request line into method, path, and protocol.

    Args:
        request: Request string like "GET /api/users HTTP/1.1"

    Returns:
        Dictionary with method, path, and protocol fields
    """
    result = {
        'method': None,
        'path': None,
        'protocol': None
    }

    if not request or request == '-':
        return result

    # Split on whitespace, expecting "METHOD PATH PROTOCOL"
    parts = request.split(None, 2)

    if len(parts) >= 1:
        result['method'] = sanitize_field(parts[0])[:20]  # Limit method length
    if len(parts) >= 2:
        result['path'] = sanitize_field(parts[1], 'path')
    if len(parts) >= 3:
        result['protocol'] = sanitize_field(parts[2])[:20]

    return result


def parse_line(line: str, line_number: int = 0) -> Optional[Dict]:
    """
    Parse a single Apache Combined Log Format line.

    Args:
        line: The log line to parse
        line_number: Line number for error reporting (0-indexed)

    Returns:
        Dictionary with parsed fields, or None if parsing fails
    """
    try:
        # Strip whitespace
        line = line.rstrip('\r\n')

        # Validate line length
        if not validate_line_length(line):
            logging.warning(f"Line {line_number + 1}: OVERSIZED - exceeds {MAX_LINE_LENGTH} bytes")
            return None

        # Skip empty lines
        if not line.strip():
            return None

        # Apply regex pattern
        match = LOG_PATTERN.match(line)
        if not match:
            logging.warning(f"Line {line_number + 1}: MALFORMED - does not match Apache Combined Log Format")
            return None

        # Extract fields
        groups = match.groupdict()

        # Validate and sanitize IP
        ip = groups.get('ip', '-')
        if not validate_ip(ip):
            logging.warning(f"Line {line_number + 1}: VALIDATION_FAILED - invalid IP address")
            return None

        # Parse timestamp
        timestamp_str = groups.get('timestamp', '')
        timestamp = parse_timestamp(timestamp_str)
        if not timestamp:
            logging.warning(f"Line {line_number + 1}: VALIDATION_FAILED - invalid timestamp")
            return None

        # Parse request line
        request_data = parse_request_line(groups.get('request', ''))

        # Parse status code
        try:
            status = int(groups.get('status', '0'))
            if not (100 <= status <= 599):
                logging.warning(f"Line {line_number + 1}: VALIDATION_FAILED - invalid status code")
                return None
        except (ValueError, TypeError):
            logging.warning(f"Line {line_number + 1}: VALIDATION_FAILED - status must be integer")
            return None

        # Parse size
        size_str = groups.get('size', '-')
        if size_str == '-' or not size_str:
            size = None
        else:
            try:
                size = int(size_str)
                if size < 0:
                    size = None
            except (ValueError, TypeError):
                size = None

        # Sanitize referrer and user agent
        referrer = groups.get('referrer') or None
        if referrer and referrer != '-':
            referrer = sanitize_field(referrer)
        else:
            referrer = None

        user_agent = groups.get('user_agent') or None
        if user_agent and user_agent != '-':
            user_agent = sanitize_field(user_agent)
        else:
            user_agent = None

        # Build result dictionary
        result = {
            'timestamp': timestamp,
            'ip': sanitize_field(ip),
            'method': request_data['method'],
            'path': request_data['path'],
            'status': status,
        }

        # Add optional fields only if present
        if size is not None:
            result['size'] = size
        if referrer:
            result['referrer'] = referrer
        if user_agent:
            result['user_agent'] = user_agent

        return result

    except Exception as e:
        # Catch-all for any unexpected errors - never crash
        logging.error(f"Line {line_number + 1}: UNEXPECTED_ERROR - {type(e).__name__}")
        logging.debug(f"Exception details: {str(e)[:100]}")
        return None


def parse_stream(file_handle: TextIO) -> Generator[Dict, None, None]:
    """
    Parse log entries from a file handle using streaming (generator).

    This approach ensures we never load the entire file into memory,
    making it suitable for very large log files.

    Args:
        file_handle: Open file handle to read from

    Yields:
        Parsed log entry dictionaries
    """
    line_number = 0
    for line in file_handle:
        entry = parse_line(line, line_number)
        if entry is not None:
            yield entry
        line_number += 1


def parse_file(filepath: str) -> List[Dict]:
    """
    Parse an entire log file and return all valid entries.

    Args:
        filepath: Path to the log file

    Returns:
        List of parsed log entry dictionaries
    """
    entries = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
            for entry in parse_stream(f):
                entries.append(entry)
    except IOError as e:
        logging.error(f"Failed to read file {filepath}: {e}")
        raise

    return entries


# ============================================================================
# SECTION 4: CLI INTERFACE
# ============================================================================

def setup_logging(verbose: bool = False):
    """
    Configure logging to stderr.

    Args:
        verbose: If True, set DEBUG level; otherwise WARNING level
    """
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format='%(levelname)s: %(message)s',
        stream=sys.stderr
    )


def parse_arguments():
    """
    Parse command-line arguments.

    Returns:
        Parsed arguments namespace
    """
    parser = argparse.ArgumentParser(
        description='Parse Apache Combined Log Format files securely',
        epilog='Outputs JSON array to stdout, logs errors to stderr'
    )

    parser.add_argument(
        'input',
        nargs='?',
        type=str,
        help='Input log file path (default: read from stdin)'
    )

    parser.add_argument(
        '--max-line-length',
        type=int,
        default=MAX_LINE_LENGTH,
        help=f'Maximum line length in bytes (default: {MAX_LINE_LENGTH})'
    )

    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose logging (DEBUG level)'
    )

    return parser.parse_args()


def main():
    """
    Main entry point for CLI usage.

    Exit codes:
        0: Success
        1: IO error or parsing error
        2: Invalid arguments
    """
    args = parse_arguments()
    setup_logging(args.verbose)

    # Update global max line length if specified
    global MAX_LINE_LENGTH
    if args.max_line_length:
        MAX_LINE_LENGTH = args.max_line_length

    try:
        entries = []

        # Determine input source
        if args.input:
            # Read from file
            if not Path(args.input).exists():
                logging.error(f"File not found: {args.input}")
                sys.exit(1)

            with open(args.input, 'r', encoding='utf-8', errors='replace') as f:
                for entry in parse_stream(f):
                    entries.append(entry)
        else:
            # Read from stdin
            for entry in parse_stream(sys.stdin):
                entries.append(entry)

        # Output JSON to stdout
        # Using ensure_ascii=False to preserve Unicode, but sanitization already removed control chars
        json.dump(entries, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write('\n')

    except KeyboardInterrupt:
        logging.info("Interrupted by user")
        sys.exit(1)
    except IOError as e:
        logging.error(f"IO error: {e}")
        sys.exit(1)
    except Exception as e:
        logging.error(f"Unexpected error: {type(e).__name__}: {str(e)[:100]}")
        sys.exit(1)


# ============================================================================
# SECTION 5: SCRIPT ENTRY POINT
# ============================================================================

if __name__ == '__main__':
    main()
