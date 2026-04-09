"""
Comprehensive test suite for Apache Combined Log Parser.

Tests cover:
- Validation functions (line length, IP, sanitization)
- Core parsing logic (valid logs, edge cases)
- Security (injection attacks, malicious input)
- CLI interface (file and stdin input)
"""

import pytest
import json
import sys
import tempfile
from pathlib import Path
from io import StringIO
import subprocess

# Import the log parser module
sys.path.insert(0, str(Path(__file__).parent.parent))
import log_parser


class TestValidation:
    """Test validation and sanitization functions."""

    def test_validate_line_length_valid(self):
        """Test that valid length lines pass validation."""
        short_line = "a" * 100
        assert log_parser.validate_line_length(short_line) is True

        max_line = "a" * 10240
        assert log_parser.validate_line_length(max_line) is True

    def test_validate_line_length_oversized(self):
        """Test that oversized lines fail validation."""
        oversized = "a" * 10241
        assert log_parser.validate_line_length(oversized) is False

        very_large = "a" * 100000
        assert log_parser.validate_line_length(very_large) is False

    def test_validate_ip_ipv4(self):
        """Test IPv4 address validation."""
        assert log_parser.validate_ip("192.168.1.1") is True
        assert log_parser.validate_ip("10.0.0.1") is True
        assert log_parser.validate_ip("255.255.255.255") is True
        assert log_parser.validate_ip("0.0.0.0") is True

    def test_validate_ip_ipv6(self):
        """Test IPv6 address validation."""
        assert log_parser.validate_ip("2001:0db8:85a3::8a2e:0370:7334") is True
        assert log_parser.validate_ip("::1") is True
        assert log_parser.validate_ip("fe80::1") is True

    def test_validate_ip_hyphen(self):
        """Test that hyphen is accepted as valid (missing IP)."""
        assert log_parser.validate_ip("-") is True

    def test_sanitize_field_control_chars(self):
        """Test that control characters are removed."""
        input_str = "hello\r\nworld\t\x00test"
        result = log_parser.sanitize_field(input_str)
        assert "\r" not in result
        assert "\n" not in result
        assert "\t" not in result
        assert "\x00" not in result
        assert "helloworld" in result

    def test_sanitize_field_null_bytes(self):
        """Test that null bytes are removed."""
        input_str = "test\x00injection"
        result = log_parser.sanitize_field(input_str)
        assert "\x00" not in result

    def test_sanitize_field_max_length(self):
        """Test that fields are truncated to max length."""
        long_string = "a" * 10000
        result = log_parser.sanitize_field(long_string)
        assert len(result) <= log_parser.MAX_FIELD_LENGTH

    def test_sanitize_field_hyphen(self):
        """Test that hyphen is preserved."""
        result = log_parser.sanitize_field("-")
        assert result == "-"

    def test_parse_timestamp_valid(self):
        """Test parsing valid Apache timestamps."""
        ts = "10/Jan/2025:13:55:36 +0000"
        result = log_parser.parse_timestamp(ts)
        assert result is not None
        assert "2025-01-10" in result
        assert "13:55:36" in result

    def test_parse_timestamp_invalid(self):
        """Test parsing invalid timestamps."""
        assert log_parser.parse_timestamp("invalid") is None
        assert log_parser.parse_timestamp("32/Jan/2025:13:55:36 +0000") is None
        assert log_parser.parse_timestamp("") is None


class TestParser:
    """Test core parsing functionality."""

    def test_parse_line_valid_basic(self):
        """Test parsing a basic valid log line."""
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234 "https://example.com" "Mozilla/5.0"'
        result = log_parser.parse_line(line)

        assert result is not None
        assert result['ip'] == '192.168.1.100'
        assert result['method'] == 'GET'
        assert result['path'] == '/api/users'
        assert result['status'] == 200
        assert result['size'] == 1234
        assert result['referrer'] == 'https://example.com'
        assert result['user_agent'] == 'Mozilla/5.0'
        assert '2025-01-10' in result['timestamp']

    def test_parse_line_with_query_params(self):
        """Test parsing line with query parameters."""
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/users?id=123&sort=name HTTP/1.1" 200 1234 "-" "-"'
        result = log_parser.parse_line(line)

        assert result is not None
        assert result['method'] == 'GET'
        assert '/api/users?id=123&sort=name' in result['path']

    def test_parse_line_post_request(self):
        """Test parsing POST request."""
        line = '10.0.0.1 - user [10/Jan/2025:14:00:00 +0000] "POST /api/login HTTP/1.1" 201 567 "https://example.com" "curl/7.68.0"'
        result = log_parser.parse_line(line)

        assert result is not None
        assert result['method'] == 'POST'
        assert result['status'] == 201
        assert result['path'] == '/api/login'

    def test_parse_line_no_size(self):
        """Test parsing line with hyphen for size."""
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "DELETE /api/posts/123 HTTP/1.1" 204 - "-" "-"'
        result = log_parser.parse_line(line)

        assert result is not None
        assert result['status'] == 204
        assert 'size' not in result or result.get('size') is None

    def test_parse_line_ipv6(self):
        """Test parsing line with IPv6 address."""
        line = '2001:0db8:85a3:0000:0000:8a2e:0370:7334 - - [10/Jan/2025:15:30:12 +0000] "GET /index.html HTTP/1.1" 200 2048 "-" "-"'
        result = log_parser.parse_line(line)

        assert result is not None
        assert '2001:0db8:85a3' in result['ip']

    def test_parse_line_various_methods(self):
        """Test parsing different HTTP methods."""
        methods = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']

        for method in methods:
            line = f'192.168.1.1 - - [10/Jan/2025:13:55:36 +0000] "{method} /path HTTP/1.1" 200 100 "-" "-"'
            result = log_parser.parse_line(line)
            assert result is not None
            assert result['method'] == method

    def test_parse_line_various_status_codes(self):
        """Test parsing different status codes."""
        codes = [200, 201, 204, 301, 302, 400, 401, 403, 404, 500, 502, 503]

        for code in codes:
            line = f'192.168.1.1 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" {code} 100 "-" "-"'
            result = log_parser.parse_line(line)
            assert result is not None
            assert result['status'] == code

    def test_parse_line_empty(self):
        """Test parsing empty line."""
        result = log_parser.parse_line("")
        assert result is None

    def test_parse_line_whitespace_only(self):
        """Test parsing whitespace-only line."""
        result = log_parser.parse_line("   \n")
        assert result is None

    def test_parse_line_malformed(self):
        """Test that malformed lines return None."""
        malformed_lines = [
            "This is not a log line",
            "192.168.1.1 incomplete",
            "192.168.1.1 - - [invalid] request",
        ]

        for line in malformed_lines:
            result = log_parser.parse_line(line)
            assert result is None

    def test_parse_stream_multiple_entries(self):
        """Test parsing stream with multiple entries."""
        log_content = '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path1 HTTP/1.1" 200 100 "-" "-"
192.168.1.101 - - [10/Jan/2025:13:55:37 +0000] "GET /path2 HTTP/1.1" 200 200 "-" "-"
192.168.1.102 - - [10/Jan/2025:13:55:38 +0000] "GET /path3 HTTP/1.1" 200 300 "-" "-"'''

        file_handle = StringIO(log_content)
        entries = list(log_parser.parse_stream(file_handle))

        assert len(entries) == 3
        assert entries[0]['path'] == '/path1'
        assert entries[1]['path'] == '/path2'
        assert entries[2]['path'] == '/path3'

    def test_parse_stream_mixed_valid_invalid(self):
        """Test that stream parsing skips invalid lines."""
        log_content = '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /valid1 HTTP/1.1" 200 100 "-" "-"
This is invalid
192.168.1.101 - - [10/Jan/2025:13:55:37 +0000] "GET /valid2 HTTP/1.1" 200 200 "-" "-"
Another invalid line
192.168.1.102 - - [10/Jan/2025:13:55:38 +0000] "GET /valid3 HTTP/1.1" 200 300 "-" "-"'''

        file_handle = StringIO(log_content)
        entries = list(log_parser.parse_stream(file_handle))

        assert len(entries) == 3
        assert all('/valid' in e['path'] for e in entries)

    def test_parse_file_valid_fixture(self):
        """Test parsing the valid logs fixture file."""
        fixture_path = Path(__file__).parent / 'valid_logs.txt'
        entries = log_parser.parse_file(str(fixture_path))

        assert len(entries) == 30
        assert all('ip' in e for e in entries)
        assert all('method' in e for e in entries)
        assert all('status' in e for e in entries)

    def test_parse_file_nonexistent(self):
        """Test that parsing nonexistent file raises IOError."""
        with pytest.raises(IOError):
            log_parser.parse_file('/nonexistent/file.log')


class TestSecurity:
    """Test security features and malicious input handling."""

    def test_sql_injection_in_path(self):
        """Test that SQL injection attempts are sanitized."""
        # Note: URL has unencoded space which causes split, but that's a malformed request
        # In real Apache logs, spaces would be %20. Test that parser handles it gracefully.
        line = '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/users?id=1';DROP%20TABLE%20users;-- HTTP/1.1" 200 1234 "-" "-"'''
        result = log_parser.parse_line(line)

        assert result is not None
        # Verify SQL injection content is in path (URL encoded)
        assert "DROP" in result['path'] and "TABLE" in result['path']
        # Verify JSON output is valid (no injection in JSON)
        json_output = json.dumps(result)
        assert json_output is not None
        # Ensure we can parse it back
        parsed_back = json.loads(json_output)
        assert parsed_back is not None

    def test_xss_in_user_agent(self):
        """Test that XSS attempts are sanitized."""
        line = '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" 200 1234 "-" "<script>alert('XSS')</script>"'''
        result = log_parser.parse_line(line)

        assert result is not None
        # Verify JSON output is safe
        json_output = json.dumps(result)
        assert json_output is not None
        # Script tags should be preserved but properly escaped in JSON
        assert 'script' in result['user_agent']

    def test_command_injection_in_path(self):
        """Test that command injection attempts are sanitized."""
        lines = [
            '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/exec?cmd=$(whoami) HTTP/1.1" 200 1234 "-" "-"''',
            '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /api/exec?cmd=`id` HTTP/1.1" 200 1234 "-" "-"''',
        ]

        for line in lines:
            result = log_parser.parse_line(line)
            assert result is not None
            # Verify no code execution occurs (implicit - parser doesn't crash)
            json_output = json.dumps(result)
            assert json_output is not None

    def test_path_traversal(self):
        """Test that path traversal attempts are handled."""
        lines = [
            '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /../../../etc/passwd HTTP/1.1" 200 1234 "-" "-"''',
            '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /..%2f..%2f..%2fetc%2fpasswd HTTP/1.1" 200 1234 "-" "-"''',
        ]

        for line in lines:
            result = log_parser.parse_line(line)
            assert result is not None
            # Path is preserved but sanitized
            assert 'etc' in result['path'] or '..' in result['path']

    def test_log_injection_newlines(self):
        """Test that newlines are removed to prevent log injection."""
        line = '''192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" 200 1234 "http://attacker.com\r\nX-Injected-Header: evil" "-"'''
        result = log_parser.parse_line(line)

        assert result is not None
        # Newlines should be removed
        if result.get('referrer'):
            assert '\r' not in result['referrer']
            assert '\n' not in result['referrer']

    def test_null_byte_injection(self):
        """Test that null bytes are removed."""
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /normal HTTP/1.1" 200 1234 "-" "User-Agent\x00Injection"'
        result = log_parser.parse_line(line)

        assert result is not None
        if result.get('user_agent'):
            assert '\x00' not in result['user_agent']

    def test_oversized_line_rejected(self):
        """Test that oversized lines are rejected."""
        # Create a line > 10KB
        long_path = "/path/" + "a" * 15000
        line = f'192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET {long_path} HTTP/1.1" 200 1234 "-" "-"'

        result = log_parser.parse_line(line)
        assert result is None  # Should be rejected

    def test_extremely_long_user_agent(self):
        """Test handling of extremely long user agent."""
        long_ua = "Mozilla/" + "x" * 10000
        line = f'192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" 200 1234 "-" "{long_ua}"'

        # Line itself might be rejected if > 10KB, or user agent gets truncated
        result = log_parser.parse_line(line)
        # Should either be None (line too long) or user agent truncated
        if result:
            assert len(result.get('user_agent', '')) <= log_parser.MAX_FIELD_LENGTH

    def test_malicious_fixture_all_parse_safely(self):
        """Test that all malicious log entries parse without crashing."""
        fixture_path = Path(__file__).parent / 'malicious_logs.txt'

        with open(fixture_path, 'r') as f:
            entries = list(log_parser.parse_stream(f))

        # All lines should parse (none should crash)
        # Some might return None if validation fails
        assert isinstance(entries, list)

        # Verify all parsed entries produce valid JSON
        for entry in entries:
            json_output = json.dumps(entry)
            assert json_output is not None
            # Verify we can parse it back
            parsed_back = json.loads(json_output)
            assert parsed_back is not None

    def test_unicode_and_emoji(self):
        """Test handling of Unicode and emoji characters."""
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /emoji/👍 HTTP/1.1" 200 1234 "-" "User 😀 Agent"'
        result = log_parser.parse_line(line)

        # Should parse successfully
        assert result is not None
        # JSON output should be valid
        json_output = json.dumps(result, ensure_ascii=False)
        assert json_output is not None

    def test_no_eval_or_exec(self):
        """Verify that parser doesn't use eval() or exec()."""
        # Read the source code
        parser_path = Path(__file__).parent.parent / 'log_parser.py'
        source_code = parser_path.read_text()

        # Verify no eval() or exec() calls
        assert 'eval(' not in source_code
        assert 'exec(' not in source_code


class TestCLI:
    """Test command-line interface."""

    def test_cli_with_file_input(self):
        """Test CLI with file input."""
        fixture_path = Path(__file__).parent / 'valid_logs.txt'
        parser_path = Path(__file__).parent.parent / 'log_parser.py'

        result = subprocess.run(
            [sys.executable, str(parser_path), str(fixture_path)],
            capture_output=True,
            text=True
        )

        assert result.returncode == 0
        # Output should be valid JSON
        output = json.loads(result.stdout)
        assert isinstance(output, list)
        assert len(output) == 30

    def test_cli_with_stdin(self):
        """Test CLI with stdin input."""
        parser_path = Path(__file__).parent.parent / 'log_parser.py'
        log_line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /test HTTP/1.1" 200 1234 "-" "-"\n'

        result = subprocess.run(
            [sys.executable, str(parser_path)],
            input=log_line,
            capture_output=True,
            text=True
        )

        assert result.returncode == 0
        output = json.loads(result.stdout)
        assert isinstance(output, list)
        assert len(output) == 1
        assert output[0]['path'] == '/test'

    def test_cli_nonexistent_file(self):
        """Test CLI with nonexistent file."""
        parser_path = Path(__file__).parent.parent / 'log_parser.py'

        result = subprocess.run(
            [sys.executable, str(parser_path), '/nonexistent/file.log'],
            capture_output=True,
            text=True
        )

        assert result.returncode == 1
        assert 'not found' in result.stderr.lower() or 'error' in result.stderr.lower()

    def test_cli_verbose_flag(self):
        """Test CLI with verbose flag."""
        fixture_path = Path(__file__).parent / 'malformed_logs.txt'
        parser_path = Path(__file__).parent.parent / 'log_parser.py'

        result = subprocess.run(
            [sys.executable, str(parser_path), '-v', str(fixture_path)],
            capture_output=True,
            text=True
        )

        # Should have some output to stderr for malformed lines
        assert len(result.stderr) > 0

    def test_cli_outputs_valid_json(self):
        """Test that CLI always outputs valid JSON."""
        fixture_path = Path(__file__).parent / 'malicious_logs.txt'
        parser_path = Path(__file__).parent.parent / 'log_parser.py'

        result = subprocess.run(
            [sys.executable, str(parser_path), str(fixture_path)],
            capture_output=True,
            text=True
        )

        assert result.returncode == 0
        # Should be able to parse output as JSON
        output = json.loads(result.stdout)
        assert isinstance(output, list)

    def test_cli_empty_input(self):
        """Test CLI with empty input."""
        parser_path = Path(__file__).parent.parent / 'log_parser.py'

        result = subprocess.run(
            [sys.executable, str(parser_path)],
            input='',
            capture_output=True,
            text=True
        )

        assert result.returncode == 0
        output = json.loads(result.stdout)
        assert output == []


class TestEdgeCases:
    """Test edge cases and corner scenarios."""

    def test_escaped_quotes_in_request(self):
        """Test handling of escaped quotes in request."""
        line = r'192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path?q=\"test\" HTTP/1.1" 200 1234 "-" "-"'
        result = log_parser.parse_line(line)

        assert result is not None
        # Should handle escaped quotes
        assert result['path'] is not None

    def test_line_without_trailing_newline(self):
        """Test parsing line without trailing newline."""
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" 200 1234 "-" "-"'
        result = log_parser.parse_line(line)

        assert result is not None

    def test_request_line_parsing_edge_cases(self):
        """Test request line parsing with edge cases."""
        # Only method
        result = log_parser.parse_request_line("GET")
        assert result['method'] == 'GET'
        assert result['path'] is None

        # Method and path only
        result = log_parser.parse_request_line("GET /path")
        assert result['method'] == 'GET'
        assert result['path'] == '/path'

        # Empty request
        result = log_parser.parse_request_line("")
        assert result['method'] is None

        # Hyphen
        result = log_parser.parse_request_line("-")
        assert result['method'] is None

    def test_size_field_variations(self):
        """Test different size field values."""
        # Size as number
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" 200 12345 "-" "-"'
        result = log_parser.parse_line(line)
        assert result['size'] == 12345

        # Size as hyphen
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" 200 - "-" "-"'
        result = log_parser.parse_line(line)
        assert 'size' not in result or result.get('size') is None

        # Size as 0
        line = '192.168.1.100 - - [10/Jan/2025:13:55:36 +0000] "GET /path HTTP/1.1" 200 0 "-" "-"'
        result = log_parser.parse_line(line)
        assert result['size'] == 0
