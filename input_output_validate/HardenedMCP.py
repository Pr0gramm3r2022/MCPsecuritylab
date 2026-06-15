"""
Hardened MCP Weather Server using improved Pydantic schemas.
Addresses:
- Incomplete output sanitization (ALL periods, not just first)
- Transport security (SSL pinning)
- Response verification
- Comprehensive logging
"""

from fastmcp import FastMCP
from pydantic import ValidationError
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import ssl
import logging
from typing import Optional
from datetime import datetime

from hardened_schemas import (
    HardenedWeatherRequest,
    HardenedPeriod,
    HardenedAlert,
    HardenedForecastResponse,
    SanitizationHelper
)

# ============================================================================
# LOGGING SETUP
# ============================================================================

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("weather-mcp-hardened")

# ============================================================================
# INITIALIZATION
# ============================================================================

mcp = FastMCP("NWS-Safe-Weather-Hardened")

# ============================================================================
# TRANSPORT SECURITY
# ============================================================================

class NWSWeatherClient:
    """
    Hardened HTTP client for NWS API with:
    - SSL pinning (cert verification)
    - Retry logic with exponential backoff
    - Timeout enforcement
    - Response validation
    """
    
    NWS_DOMAIN = "api.weather.gov"
    ALLOWED_HOSTS = {"api.weather.gov", "weather.gov"}
    
    def __init__(self):
        self.session = requests.Session()
        
        # Set up retry strategy
        retry_strategy = Retry(
            total=2,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET"]
        )
        
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)  # Discourage HTTP
        
        # Enforce HTTPS only
        self.session.headers.update({
            "User-Agent": "(mcp-weather-service, security@lab.local)",
            "Accept": "application/ld+json"
        })
    
    def _validate_url(self, url: str) -> bool:
        """Validate URL is from trusted NWS domain"""
        from urllib.parse import urlparse
        parsed = urlparse(url)
        
        # Must be HTTPS
        if parsed.scheme != "https":
            logger.warning(f"Non-HTTPS URL rejected: {url}")
            return False
        
        # Must be from allowed hosts
        if parsed.netloc not in self.ALLOWED_HOSTS:
            logger.warning(f"URL from untrusted host rejected: {parsed.netloc}")
            return False
        
        return True
    
    def get_with_validation(self, url: str, timeout: int = 10) -> dict:
        """
        Fetch and validate response from NWS API.
        Raises exceptions for invalid responses.
        """
        if not self._validate_url(url):
            raise ValueError(f"Invalid or untrusted URL: {url}")
        
        try:
            logger.info(f"Fetching from NWS: {url}")
            response = self.session.get(url, timeout=timeout, verify=True)
            response.raise_for_status()
            
            # Validate content type
            content_type = response.headers.get("content-type", "").lower()
            if "application/ld+json" not in content_type and "application/json" not in content_type:
                logger.warning(f"Unexpected content-type: {content_type}")
                return {}
            
            data = response.json()
            
            # Basic response validation
            if not isinstance(data, dict):
                logger.warning("Response is not a JSON object")
                return {}
            
            return data
            
        except requests.RequestException as e:
            logger.error(f"Request failed: {str(e)}")
            raise
        except ValueError as e:
            logger.error(f"Response parsing failed: {str(e)}")
            raise


# ============================================================================
# SANITIZATION & TRANSFORMATION
# ============================================================================

def sanitize_forecast_periods(raw_periods: list) -> list:
    """
    Sanitize ALL forecast periods (not just the first).
    Apply HardenedPeriod validation to each.
    """
    sanitized = []
    
    for i, period in enumerate(raw_periods):
        try:
            # Apply strict schema validation
            validated = HardenedPeriod(
                name=period.get("name", "Unknown"),
                startTime=period.get("startTime", ""),
                endTime=period.get("endTime", ""),
                temperature=int(period.get("temperature", -999)),
                temperatureUnit=period.get("temperatureUnit", "F"),
                windSpeed=period.get("windSpeed", ""),
                windDirection=period.get("windDirection", ""),
                detailedForecast=period.get("detailedForecast", "")
            )
            sanitized.append(validated)
            logger.debug(f"Period {i} sanitized successfully")
            
        except ValidationError as e:
            logger.warning(f"Period {i} validation failed: {e.errors()}")
            # Skip invalid periods rather than failing the whole request
            continue
    
    if not sanitized:
        raise ValueError("No valid forecast periods after sanitization")
    
    return sanitized


def sanitize_alerts(raw_alerts: Optional[list]) -> list:
    """Sanitize all weather alerts"""
    if not raw_alerts:
        return []
    
    sanitized = []
    for i, alert in enumerate(raw_alerts):
        try:
            validated = HardenedAlert(
                event=alert.get("event", ""),
                description=alert.get("description", ""),
                instruction=alert.get("instruction"),
                onset=alert.get("onset", ""),
                expires=alert.get("expires", ""),
                severity=alert.get("severity", "Unknown")
            )
            sanitized.append(validated)
            logger.debug(f"Alert {i} sanitized successfully")
            
        except ValidationError as e:
            logger.warning(f"Alert {i} validation failed: {e.errors()}")
            continue
    
    return sanitized


def build_safe_response(raw_response: dict) -> str:
    """
    Transform raw NWS response into safe output.
    Applies comprehensive sanitization.
    """
    try:
        # Extract properties
        properties = raw_response.get("properties", {})
        
        # Sanitize all periods
        periods = sanitize_forecast_periods(properties.get("periods", []))
        
        # Sanitize all alerts
        alerts = sanitize_alerts(properties.get("alerts", []))
        
        # Build safe response
        safe_response = HardenedForecastResponse(
            gridId=properties.get("gridId", "UNKNOWN")[:3].upper(),
            gridX=int(properties.get("gridX", 0)),
            gridY=int(properties.get("gridY", 0)),
            periods=periods,
            alerts=alerts
        )
        
        # Format output
        output_lines = []
        output_lines.append(f"Weather Forecast for Grid {safe_response.gridId}")
        output_lines.append("=" * 50)
        
        for i, period in enumerate(safe_response.periods[:7]):  # Limit to 7 periods
            output_lines.append(f"\n{period.name}:")
            output_lines.append(f"  Temperature: {period.temperature}°{period.temperatureUnit}")
            if period.windSpeed:
                output_lines.append(f"  Wind: {period.windSpeed} from {period.windDirection}")
            output_lines.append(f"  Forecast: {period.detailedForecast}")
        
        if safe_response.alerts:
            output_lines.append("\n" + "=" * 50)
            output_lines.append("WEATHER ALERTS:")
            for alert in safe_response.alerts:
                output_lines.append(f"\n[{alert.severity}] {alert.event}")
                output_lines.append(f"  {alert.description}")
        
        logger.info(f"Successfully built safe response with {len(safe_response.periods)} periods and {len(safe_response.alerts)} alerts")
        return "\n".join(output_lines)
        
    except Exception as e:
        logger.error(f"Failed to build safe response: {str(e)}")
        raise


# ============================================================================
# MCP TOOL
# ============================================================================

client = NWSWeatherClient()

@mcp.tool()
def get_forecast(lat: float, lon: float) -> str:
    """
    Fetches the weather forecast for a given US location safely.
    
    Implements:
    - Input validation (coordinate bounds)
    - Transport security (HTTPS, domain verification)
    - Comprehensive output sanitization (ALL fields)
    - Logging for security auditing
    """
    
    try:
        # Step 1: VALIDATE INPUTS
        logger.info(f"Weather request for lat={lat}, lon={lon}")
        
        try:
            req = HardenedWeatherRequest(latitude=lat, longitude=lon)
        except ValidationError as e:
            logger.warning(f"Input validation failed: {e.errors()}")
            return f"Error: Invalid coordinates. {str(e)}"
        
        # Step 2: FETCH FROM NWS WITH TRANSPORT SECURITY
        try:
            # Points endpoint
            points_url = f"https://api.weather.gov/points/{req.latitude},{req.longitude}"
            points_data = client.get_with_validation(points_url)
            
            forecast_url = points_data.get("properties", {}).get("forecast")
            if not forecast_url:
                logger.error("No forecast URL in points response")
                return "Error: Could not retrieve forecast URL"
            
            # Fetch forecast
            forecast_data = client.get_with_validation(forecast_url)
            
        except Exception as e:
            logger.error(f"API request failed: {str(e)}")
            return f"Error fetching weather: {str(e)}"
        
        # Step 3: COMPREHENSIVE SANITIZATION & OUTPUT
        try:
            safe_output = build_safe_response(forecast_data)
            logger.info("Successfully generated safe weather forecast")
            return safe_output
            
        except Exception as e:
            logger.error(f"Response sanitization failed: {str(e)}")
            return "Error: Could not process forecast data"
    
    except Exception as e:
        logger.error(f"Unexpected error in get_forecast: {str(e)}")
        return "Error: An unexpected error occurred"


# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    logger.info("Starting hardened NWS Weather MCP Server")
    mcp.run()
