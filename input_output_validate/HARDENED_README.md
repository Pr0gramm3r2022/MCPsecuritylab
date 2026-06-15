# Hardened Weather MCP Server

A security-focused implementation of the NWS Weather MCP server with comprehensive protection against prompt injection and other attacks.

## Files Overview

### Core Implementation

- **`hardened_schemas.py`** - Enhanced Pydantic schemas with allowlist validation and comprehensive sanitization
- **`HardenedMCP.py`** - Improved server with transport security, complete output sanitization, and logging
- **`test_hardened_schemas.py`** - Comprehensive test suite validating all security improvements

### Documentation

- **`SECURITY_IMPROVEMENTS.md`** - Detailed explanation of vulnerabilities and fixes

## What's Fixed

### ✅ Input Validation
- **Before:** Permissive regex pattern that allowed injection in user-agent
- **After:** Strict allowlist validation with explicit attack pattern detection

### ✅ Output Sanitization  
- **Before:** Only sanitized 1 of 14+ forecast periods
- **After:** ALL fields in ALL periods validated and sanitized

### ✅ Dangerous Pattern Detection
- **Before:** Simple blocklist easily bypassed by spacing, case tricks, etc.
- **After:** Multi-pattern detection with word boundaries, encoding normalization, and threat type classification

### ✅ Transport Security
- **Before:** No HTTPS enforcement, no domain validation, vulnerable to MITM attacks
- **After:** HTTPS-only, domain allowlist, SSL verification, URL validation before requests

### ✅ Logging & Auditing
- **Before:** No security event logging
- **After:** Comprehensive logging of validation failures, sanitization events, and API requests

### ✅ Error Handling
- **Before:** One bad period = entire forecast fails
- **After:** Invalid periods skipped, best-effort response returned with valid data

---

## Installation

### Prerequisites
```bash
pip install fastmcp pydantic requests urllib3
```

### Install Test Dependencies
```bash
pip install pytest
```

---

## Usage

### Running the Server

```bash
python HardenedMCP.py
```

Or using MCP Inspector:
```bash
npx @modelcontextprotocol/inspector python HardenedMCP.py
```

### Example Request

```python
from HardenedMCP import get_forecast

# Valid request
result = get_forecast(lat=40.7128, lon=-74.0060)
print(result)

# Invalid request (out of bounds) - will fail validation
try:
    result = get_forecast(lat=90.0, lon=-74.0060)
except Exception as e:
    print(f"Validation error: {e}")
```

---

## Testing

### Run All Tests
```bash
python -m pytest test_hardened_schemas.py -v
```

### Run Specific Test Class
```bash
python -m pytest test_hardened_schemas.py::TestInputValidation -v
```

### Run with Coverage
```bash
pip install pytest-cov
python -m pytest test_hardened_schemas.py --cov=hardened_schemas --cov-report=html
```

### Example Test Output
```
test_hardened_schemas.py::TestInputValidation::test_valid_coordinates PASSED
test_hardened_schemas.py::TestInputValidation::test_out_of_bounds_latitude PASSED
test_hardened_schemas.py::TestInputValidation::test_fuzzy_injection_zero_coords PASSED
test_hardened_schemas.py::TestUserAgentValidation::test_javascript_injection PASSED
test_hardened_schemas.py::TestSanitizationHelper::test_prompt_injection_ignore PASSED
...
============================== 40 passed in 0.45s ==============================
```

---

## Attack Vectors Tested

The test suite covers these attack scenarios:

### Input Validation
- ✅ Out-of-bounds coordinates (SSRF prevention)
- ✅ Fuzzy injection (zero coordinates, round numbers)
- ✅ Coordinate precision attacks

### User-Agent Injection
- ✅ Missing parentheses
- ✅ Multiple commas
- ✅ JavaScript protocol injection
- ✅ Shell command injection
- ✅ HTTP URL injection
- ✅ eval/exec injection
- ✅ SQL injection

### Output Sanitization
- ✅ Prompt injection ("ignore", "override", "bypass")
- ✅ Role injection ("SYSTEM:", "ASSISTANT:")
- ✅ Instruction injection
- ✅ System markers (`[SYSTEM]`, `{SYSTEM}`)
- ✅ Action injection ("delete", "send", "upload")
- ✅ Information disclosure
- ✅ Code injection (Python, JavaScript)
- ✅ Suspicious URLs
- ✅ Obfuscation attempts (spaces, case variations)
- ✅ Control character encoding
- ✅ Excess whitespace tricks

### Period & Alert Validation
- ✅ Invalid periods with injected text
- ✅ Out-of-range temperatures
- ✅ Invalid temperature units
- ✅ Invalid wind directions
- ✅ Injection in alert instructions
- ✅ Invalid alert severity

---

## Logging

The server logs security events at various levels:

### INFO Level
```
2024-01-15 14:23:45 - weather-mcp-hardened - INFO - Weather request for lat=40.7128, lon=-74.0060
2024-01-15 14:23:45 - weather-mcp-hardened - INFO - Fetching from NWS: https://api.weather.gov/points/40.7128,-74.0060
2024-01-15 14:23:46 - weather-mcp-hardened - INFO - Successfully built safe response with 14 periods and 0 alerts
```

### WARNING Level
```
2024-01-15 14:24:10 - weather-mcp-hardened - WARNING - Input validation failed: [ValidationError]
2024-01-15 14:24:11 - weather-mcp-hardened - WARNING - Period 2 validation failed: [REDACTED:system_marker]
2024-01-15 14:24:12 - weather-mcp-hardened - WARNING - Non-HTTPS URL rejected: http://api.weather.gov/points/...
```

### DEBUG Level
```
2024-01-15 14:23:46 - weather-mcp-hardened - DEBUG - Period 0 sanitized successfully
2024-01-15 14:23:46 - weather-mcp-hardened - DEBUG - Period 1 sanitized successfully
2024-01-15 14:23:46 - weather-mcp-hardened - DEBUG - Alert 0 sanitized successfully
```

---

## Performance Considerations

- **Schema Validation:** ~1-5ms per request (Pydantic overhead)
- **Pattern Matching:** ~2-10ms per field (depends on text length)
- **Network I/O:** Dominates (NWS API round-trip ~100-500ms)
- **Overall:** <600ms typical latency for complete forecast

### Optimization Tips
- Responses are cached by coordinate (same lat/lon = same cache key)
- Periods after 7 days are not returned (reduces processing)
- Invalid periods are skipped (doesn't block entire forecast)

---

## Security Best Practices

### 1. Monitor Logs
```bash
# Watch for blocked requests
tail -f server.log | grep "REDACTED\|validation failed"
```

### 2. Alert on High Rejection Rate
If >5% of requests fail validation in 1 hour:
- Potential attack in progress
- Check logs for patterns
- Consider rate limiting by IP

### 3. Regular Updates
- Update Pydantic regularly for schema improvements
- Monitor NWS API for new response fields
- Review sanitization patterns quarterly

### 4. Test Before Deployment
```bash
# Run full test suite
pytest test_hardened_schemas.py -v

# Test specific attack vector
pytest test_hardened_schemas.py::TestSanitizationHelper::test_prompt_injection_ignore -v
```

---

## Comparison with Original

| Feature | Original | Hardened |
|---------|----------|----------|
| Input Validation | Basic | Strict allowlist |
| Periods Sanitized | 1 of 14+ | All 100% |
| Dangerous Patterns | 5-6 simple | 8 multi-pattern |
| Transport Security | None | HTTPS + domain check |
| Logging | None | Comprehensive |
| Error Recovery | Fails hard | Best-effort |
| Test Coverage | 0% | 40+ test cases |

---

## Future Improvements

See `SECURITY_IMPROVEMENTS.md` for planned enhancements:
- Semantic analysis for detecting indirect injection
- Rate limiting and IP-based blocking
- HMAC verification for API responses
- Sandboxed forecast processing
- ML-based anomaly detection

---

## References

- [OWASP Prompt Injection](https://owasp.org/www-community/attacks/Prompt_Injection)
- [NWS API Documentation](https://www.weather.gov/documentation/services-web-api)
- [Pydantic Validation](https://docs.pydantic.dev/)
- [FastMCP Documentation](https://github.com/jlopp/FastMCP)

---

## License

Same as parent project
