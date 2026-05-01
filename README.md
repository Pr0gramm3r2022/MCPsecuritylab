# MCPsecuritylab
building a testing security architectures and measures against attacks on MCP servers and AI Agents

# Secure Weather MCP Server

A security-hardened Model Context Protocol server that acts as a 
safety gateway between AI agents and external weather APIs.

## Threat Model
- **ASI02 - SSRF Prevention**: Geographic coordinate bounding 
  restricts requests to US locations only
- **LLM02 - Prompt Injection Defense**: Output sanitization scrubs 
  instruction-like patterns from API responses before returning 
  to the LLM

## Security Architecture
[paste your diagram or describe the two layers]

## How It Works
1. AI agent calls get_forecast tool with coordinates
2. Pydantic validates and bounds inputs (SSRF prevention)
3. NWS API fetched with compliant headers
4. Output sanitized to remove prompt injection patterns
5. Clean forecast returned to agent

## Setup
pip install fastmcp pydantic requests

## Integration
Integrated with Claude Code — register server and call 
get_forecast tool with US coordinates.

## Example
Input: lat=40.7128, lon=-74.0060 (New York)
Output: Forecast for Tonight: 65°F. Details: [sanitized]
