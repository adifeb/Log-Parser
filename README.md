# Apache Combined Log Parser

Production-ready, security-hardened parser for Apache Combined Log Format. Designed to safely handle logs that may contain malicious payloads, extremely long lines, or injection attempts.

## Features

- **Security First**: Validates and sanitizes all input to prevent injection attacks
- **Memory Efficient**: Stream processing for large files (doesn't load entire file into memory)
- **Robust Error Handling**: Never crashes on malformed input
- **JSON Output**: Clean, structured data ready for downstream processing
- **Flexible Input**: Read from files or stdin
- **Comprehensive Testing**: 50+ test cases covering security, edge cases, and functionality

## Installation

No external dependencies required for the parser itself (Python 3.7+ only).

For running tests:
```bash
pip install -r requirements.txt
```

## Quick Start

### Command Line Usage

```bash
# Parse a log file
python log_parser.py /var/log/apache/access.log > output.json

# Parse from stdin
cat access.log | python log_parser.py > output.json

# With error logging
python log_parser.py access.log > output.json 2> errors.log

# Verbose mode (detailed error logging)
python log_parser.py -v access.log > output.json 2> errors.log

# Make it executable (optional)
chmod +x log_parser.py
./log_parser.py access.log > output.json
```

### Programmatic Usage

```python
from log_parser import parse_file, parse_stream

# Parse entire file
entries = parse_file('/var/log/apache/access.log')
for entry in entries:
    print(f"{entry['ip']} - {entry['method']} {entry['path']} - {entry['status']}")

# Stream processing (memory efficient)
with open('/var/log/apache/access.log', 'r') as f:
    for entry in parse_stream(f):
        # Process one entry at a time
        if entry['status'] >= 400:
            print(f"Error: {entry}")
```

## Apache Combined Log Format

The parser supports the Apache Combined Log Format:
```
%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"
```

Example log line:
```
192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234 "https://example.com" "Mozilla/5.0"
```

## Output Format

Parsed entries are returned as JSON objects:

```json
{
  "timestamp": "2025-01-10T13:55:36+00:00",
  "ip": "192.168.1.100",
  "method": "GET",
  "path": "/api/users",
  "status": 200,
  "size": 1234,
  "referrer": "https://example.com",
  "user_agent": "Mozilla/5.0"
}
```

**Field Notes:**
- `timestamp`: ISO 8601 format
- `status`: Integer (100-599)
- `size`: Integer bytes, omitted if not available (hyphen in log)
- `referrer`: Omitted if not present or is hyphen
- `user_agent`: Omitted if not present or is hyphen

## Security Features

### Input Validation

1. **Line Length Limit**: Rejects lines exceeding 10KB (configurable)
2. **Field Length Limit**: Truncates individual fields exceeding 8KB
3. **IP Validation**: Basic IPv4/IPv6 format validation
4. **Type Validation**: Status codes and sizes must be valid integers
5. **Timestamp Validation**: Ensures timestamps parse correctly

### Sanitization

1. **Control Character Removal**: Strips `\r`, `\n`, `\t`, `\0`, and other control characters
2. **Null Byte Removal**: Prevents null byte injection
3. **JSON-Safe Output**: Proper escaping for downstream use
4. **No Code Execution**: Never uses `eval()`, `exec()`, or dynamic imports

### Attack Mitigation

The parser safely handles:
- SQL injection in paths: `GET /api/users?id=1'; DROP TABLE users;--`
- XSS in user agents: `<script>alert('XSS')</script>`
- Log injection via newlines: `GET /path\r\n192.168.1.1 - - [...]`
- Command injection: `GET /api/$(whoami)`
- Path traversal: `GET /../../../etc/passwd`
- Oversized lines (>10KB)
- Extremely long fields
- Unicode and emoji characters

### Privacy

- Error logs never expose full log lines (may contain sensitive data)
- Only safe error messages and line numbers are logged to stderr

## Command Line Options

```
usage: log_parser.py [-h] [--max-line-length MAX_LINE_LENGTH] [-v] [input]

positional arguments:
  input                 Input log file path (default: read from stdin)

options:
  -h, --help            Show help message and exit
  --max-line-length N   Maximum line length in bytes (default: 10240)
  -v, --verbose         Enable verbose logging (DEBUG level)
```

## Error Handling

The parser follows a "skip and log" approach:
- **Malformed lines**: Skipped, error logged to stderr
- **Oversized lines**: Rejected, warning logged
- **Validation failures**: Line skipped, warning logged
- **Unexpected errors**: Caught, logged, processing continues

Error categories logged to stderr:
- `OVERSIZED`: Line exceeds maximum length
- `MALFORMED`: Line doesn't match Apache Combined Log Format
- `VALIDATION_FAILED`: Field validation failed
- `UNEXPECTED_ERROR`: Caught exception (shouldn't happen)

## Performance

- **Streaming**: Uses generators to process one line at a time
- **Memory**: Constant memory usage regardless of file size
- **Regex**: Compiled pattern for efficient matching
- **Suitable for**: Multi-GB log files on production servers

## Testing

Run the comprehensive test suite:

```bash
# Install test dependencies
pip install -r requirements.txt

# Run all tests
pytest tests/ -v

# Run specific test categories
pytest tests/test_log_parser.py::TestSecurity -v
pytest tests/test_log_parser.py::TestParser -v

# Run with coverage
pytest tests/ --cov=log_parser --cov-report=html
```

Test coverage includes:
- ✅ Validation functions (line length, IP, sanitization)
- ✅ Core parsing logic (valid logs, malformed logs)
- ✅ Security (SQL injection, XSS, command injection, log injection)
- ✅ CLI interface (file input, stdin, error handling)
- ✅ Edge cases (Unicode, escaped quotes, missing fields)

## Production Deployment

### Recommendations

1. **Rate Limiting**: Implement rate limiting in your application to prevent DoS
2. **File Size Limits**: Set maximum file size limits before parsing
3. **Monitoring**: Monitor error rates in stderr output
4. **Log Rotation**: Use with logrotate for continuous log processing

### Example: Parse Rotated Logs

```bash
#!/bin/bash
# Parse all rotated Apache logs

for logfile in /var/log/apache/access.log*; do
    if [[ $logfile == *.gz ]]; then
        zcat "$logfile" | python log_parser.py > "parsed_$(basename $logfile .gz).json" 2>> parse_errors.log
    else
        python log_parser.py "$logfile" > "parsed_$(basename $logfile).json" 2>> parse_errors.log
    fi
done
```

### Example: Real-Time Monitoring

```bash
# Monitor access log in real-time
tail -f /var/log/apache/access.log | python log_parser.py | jq '.[] | select(.status >= 500)'
```

### Example: Filter and Analyze

```python
from log_parser import parse_file
import json

# Parse and filter
entries = parse_file('/var/log/apache/access.log')

# Find all 4xx and 5xx errors
errors = [e for e in entries if e['status'] >= 400]

# Group by status code
from collections import Counter
status_counts = Counter(e['status'] for e in entries)

print(json.dumps(dict(status_counts), indent=2))
```

## API Reference

### Functions

#### `parse_line(line: str, line_number: int = 0) -> Optional[Dict]`

Parse a single Apache Combined Log Format line.

**Parameters:**
- `line`: The log line to parse
- `line_number`: Line number for error reporting (0-indexed)

**Returns:** Dictionary with parsed fields, or `None` if parsing fails

**Example:**
```python
result = parse_line('192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234 "-" "-"')
# Returns: {'timestamp': '2025-01-10T13:55:36+00:00', 'ip': '192.168.1.100', ...}
```

#### `parse_stream(file_handle: TextIO) -> Generator[Dict, None, None]`

Parse log entries from a file handle using streaming.

**Parameters:**
- `file_handle`: Open file handle to read from

**Yields:** Parsed log entry dictionaries

**Example:**
```python
with open('access.log', 'r') as f:
    for entry in parse_stream(f):
        print(entry['ip'], entry['path'])
```

#### `parse_file(filepath: str) -> List[Dict]`

Parse an entire log file and return all valid entries.

**Parameters:**
- `filepath`: Path to the log file

**Returns:** List of parsed log entry dictionaries

**Raises:** `IOError` if file cannot be read

**Example:**
```python
entries = parse_file('/var/log/apache/access.log')
print(f"Parsed {len(entries)} entries")
```

#### `validate_line_length(line: str, max_length: int = 10240) -> bool`

Validate that a line does not exceed maximum allowed length.

**Parameters:**
- `line`: The log line to validate
- `max_length`: Maximum allowed length in bytes

**Returns:** `True` if line is within limits, `False` otherwise

#### `sanitize_field(value: str, field_type: str = 'string') -> str`

Sanitize a field value to prevent injection attacks.

**Parameters:**
- `value`: The field value to sanitize
- `field_type`: Type of field ('string', 'int', 'path', etc.)

**Returns:** Sanitized string value

## License

MIT License - feel free to use in production.

## Contributing

Contributions welcome! Please ensure:
- All tests pass: `pytest tests/ -v`
- Security features are maintained
- Code follows existing style
- New features include tests

## Support

For issues or questions:
- Check the test suite for usage examples
- Review security features section
- Open an issue with log samples (redact sensitive data)
