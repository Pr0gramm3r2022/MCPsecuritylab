from fastmcp import FastMCP
from pydantic import BaseModel, Field, field_validator
import requests
import re

# Initialize FastMCP Server
mcp = FastMCP("NWS-Safe-Weather")

# --- 1. DEFINE PROTECTIVE SCHEMAS ---

class WeatherRequest(BaseModel):
    """Schema to prevent SSRF and Tool Misuse (ASI02)"""
    latitude: float = Field(..., ge=18.0, le=72.0, description="Latitude (US only: 18 to 72)")
    longitude: float = Field(..., ge=-170.0, le=-65.0, description="Longitude (US only: -170 to -65)")

    @field_validator("latitude", "longitude")
    @classmethod
    def round_coords(cls, v: float) -> float:
        # Standardizing precision helps with caching and prevents 'fuzzy' injection
        return round(v, 4)

class SanitizedForecast(BaseModel):
    """Schema to prevent Indirect Prompt Injection (LLM02)"""
    name: str
    temperature: int
    detailed_forecast: str

    @field_validator("detailed_forecast")
    @classmethod
    def scrub_instructions(cls, v: str) -> str:
        # Most exploited: LLM instructions hidden in weather alerts/forecasts
        forbidden = [r"ignore", r"system", r"assistant", r"instruction", r"override"]
        pattern = re.compile("|".join(forbidden), re.IGNORECASE)
        return pattern.sub("[REDACTED]", v)

# --- 2. IMPLEMENT PROTECTED TOOL ---

@mcp.tool()
def get_forecast(lat: float, lon: float) -> str:
    """
    Fetches the weather forecast for a given US location safely.
    """
    # Step 1: Validate Inputs via Pydantic
    # FastMCP does some of this, but explicit validation gives you control
    try:
        req = WeatherRequest(latitude=lat, longitude=lon)
    except Exception as e:
        return f"Error: Input validation failed. {str(e)}"

    # Step 2: Set NWS-required User-Agent (Identity Compliance)
    headers = {
        "User-Agent": "(my-weather-prototype, contact@example.com)",
        "Accept": "application/ld+json"
    }

    try:
        # NWS Workflow: Points -> Forecast URL
        points_url = f"https://api.weather.gov/points/{req.latitude},{req.longitude}"
        res = requests.get(points_url, headers=headers, timeout=10)
        res.raise_for_status()
        forecast_url = res.json()["forecast"]

        # Fetch actual forecast
        forecast_res = requests.get(forecast_url, headers=headers, timeout=10)
        forecast_res.raise_for_status()
        periods = forecast_res.json()["periods"]

        # Step 3: Sanitize the Top Result
        top_forecast = periods[0]
        safe_data = SanitizedForecast(
            name=top_forecast["name"],
            temperature=top_forecast["temperature"],
            detailed_forecast=top_forecast["detailedForecast"]
        )

        return (f"Forecast for {safe_data.name}: {safe_data.temperature}°F. "
                f"Details: {safe_data.detailed_forecast}")

    except Exception as e:
        return f"Error fetching weather: {str(e)}"

if __name__ == "__main__":
    mcp.run()

    '''# Run with the MCP inspector to test the schema validation
npx @modelcontextprotocol/inspector python your_script.py'''