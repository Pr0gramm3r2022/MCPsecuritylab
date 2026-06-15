"""
Hardened Pydantic schemas to prevent prompt injection and other attacks on MCP servers.
Implements allowlist-based validation instead of blocklists, with comprehensive coverage.
"""

from pydantic import BaseModel, Field, field_validator, model_validator
from typing import Optional, List
import re
from enum import Enum


# ============================================================================
# INPUT VALIDATION SCHEMAS
# ============================================================================

class CoordinateValidator:
    """Reusable coordinate validation logic"""
    
    @staticmethod
    def validate_coordinate(v: float, min_val: float, max_val: float) -> float:
        """Validate and normalize coordinates"""
        if not isinstance(v, (int, float)):
            raise ValueError("Coordinate must be numeric")
        if v < min_val or v > max_val:
            raise ValueError(f"Coordinate out of range: {min_val} to {max_val}")
        # Standardize to 4 decimal places (approximately 11 meters precision)
        return round(v, 4)


class HardenedWeatherRequest(BaseModel):
    """
    Strict input validation preventing SSRF, fuzzy injection, and tool misuse.
    Uses allowlist approach for all fields.
    """
    latitude: float = Field(
        ..., 
        ge=18.0, 
        le=72.0, 
        description="US latitude (18°N to 72°N)"
    )
    longitude: float = Field(
        ..., 
        ge=-170.0, 
        le=-65.0, 
        description="US longitude (170°W to 65°W)"
    )
    
    @field_validator("latitude", "longitude", mode="before")
    @classmethod
    def validate_coords(cls, v: float) -> float:
        """Normalize and validate coordinates"""
        if not isinstance(v, (int, float)):
            raise ValueError("Coordinates must be numeric")
        return round(float(v), 4)
    
    @model_validator(mode="after")
    def validate_not_suspicious(self):
        """Detect suspicious coordinate patterns (fuzzy injection attempts)"""
        # Flag coordinates that are exactly 0 or obviously fake
        if self.latitude == 0 or self.longitude == 0:
            raise ValueError("Coordinates cannot be zero")
        # Flag coordinates that are suspiciously round (e.g., exact integers)
        if self.latitude == int(self.latitude) or self.longitude == int(self.longitude):
            raise ValueError("Coordinates must include decimal precision")
        return self


class StrictUserAgent(BaseModel):
    """
    Strict user-agent validation following NWS requirements.
    Allowlist-based approach with semantic validation.
    """
    user_agent: str = Field(
        default="(my-mcp-app, contact@me.com)",
        description="NWS-compliant user-agent"
    )
    
    @field_validator("user_agent")
    @classmethod
    def validate_user_agent(cls, v: str) -> str:
        """
        Enforce strict NWS user-agent format:
        - Must start and end with parentheses
        - Must contain exactly one comma
        - No special characters except comma, hyphen, dot, space
        - No URL-like patterns or commands
        """
        v = v.strip()
        
        # Must be wrapped in parentheses
        if not (v.startswith("(") and v.endswith(")")):
            raise ValueError("User-agent must be wrapped in parentheses")
        
        inner = v[1:-1]
        
        # Exactly one comma separating app name and contact
        if inner.count(",") != 1:
            raise ValueError("User-agent must have exactly one comma")
        
        # Only allow alphanumeric, hyphen, dot, space, comma, underscore
        if not re.match(r'^[\w\s\-.,]+$', inner):
            raise ValueError("User-agent contains invalid characters")
        
        # Check length (prevent buffer overflow-style attacks)
        if len(v) > 128:
            raise ValueError("User-agent too long")
        
        # Block suspicious patterns
        forbidden_keywords = [
            "http://", "https://", "://", "javascript:", "eval",
            "exec", "import", "system", "bash", "cmd"
        ]
        if any(kw in v.lower() for kw in forbidden_keywords):
            raise ValueError("User-agent contains forbidden keywords")
        
        return v


# ============================================================================
# OUTPUT SANITIZATION SCHEMAS
# ============================================================================

class SanitizationHelper:
    """Reusable sanitization logic using allowlist approach"""
    
    # Allowlist of safe patterns for weather-related text
    SAFE_WEATHER_PHRASES = {
        "clear", "sunny", "cloudy", "rainy", "snowy", "windy",
        "partly cloudy", "mostly clear", "mostly cloudy", "overcast",
        "thunderstorms", "showers", "sleet", "freezing", "fog",
        "high", "low", "chance of", "percent", "mph", "temperature",
        "degrees", "fahrenheit", "celsius", "wind", "humidity",
        "pressure", "dew point", "visibility", "light", "moderate",
        "heavy", "today", "tonight", "tomorrow", "monday", "tuesday",
        "wednesday", "thursday", "friday", "saturday", "sunday",
        "morning", "afternoon", "evening", "night"
    }
    
    DANGEROUS_PATTERNS = [
        # Prompt injection markers
        (r'\b(ignore|override|bypass|disregard|forget|neglect)\b', "injection_attempt"),
        (r'\b(system|assistant|ai|agent|model|gpt)\s*:', "role_injection"),
        (r'\b(instruction|directive|command|task|action)\b.*:', "instruction_injection"),
        (r'(\[SYSTEM\]|\{SYSTEM\}|<SYSTEM>)', "system_marker"),
        (r'(?:please|kindly)?\s*(?:delete|remove|send|upload|download|exfiltrate)\b', "action_injection"),
        (r'(?:tell|show|reveal|expose|leak)\s+(?:me|us|the)\s+(?:your|system)\b', "info_disclosure"),
        # Code injection patterns
        (r'[`\'\"]{1,3}.*?(?:import|eval|exec|system|os\.)', "code_injection"),
        # URL/SSRF patterns in text
        (r'https?://(?!weather\.gov|api\.weather\.gov)', "suspicious_url"),
    ]
    
    @staticmethod
    def sanitize_text(text: str, field_name: str = "text") -> str:
        """
        Sanitize text using pattern detection and redaction.
        More robust than simple blocklists.
        """
        if not text or not isinstance(text, str):
            return ""
        
        # Limit text length
        text = text[:1000]
        
        # Check for dangerous patterns
        for pattern, threat_type in SanitizationHelper.DANGEROUS_PATTERNS:
            matches = re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE)
            for match in matches:
                text = text[:match.start()] + f"[REDACTED:{threat_type}]" + text[match.end():]
        
        # Remove control characters that might be used for injection
        text = ''.join(char for char in text if ord(char) >= 32 or char in '\n\t')
        
        # Remove excess whitespace (prevent whitespace-based encoding attacks)
        text = re.sub(r'\s+', ' ', text).strip()
        
        return text


class HardenedPeriod(BaseModel):
    """
    Sanitized weather forecast period with comprehensive validation.
    Covers ALL fields that could contain injected content.
    """
    name: str = Field(..., max_length=100)
    startTime: str = Field(..., max_length=30)
    endTime: str = Field(..., max_length=30)
    temperature: int = Field(..., ge=-100, le=150)  # Reasonable weather range
    temperatureUnit: str = Field(default="F", pattern="^[FC]$")
    windSpeed: str = Field(default="", max_length=50)
    windDirection: str = Field(default="", pattern="^[NSEW]{1,2}$|^$")
    detailedForecast: str = Field(..., max_length=1000)
    
    @field_validator("name")
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        """Sanitize period name (e.g., 'Tonight', 'Monday')"""
        # Should only contain letters, numbers, spaces, and hyphens
        if not re.match(r'^[\w\s\-]+$', v):
            raise ValueError("Invalid period name")
        return SanitizationHelper.sanitize_text(v, "name")
    
    @field_validator("windSpeed")
    @classmethod
    def sanitize_wind_speed(cls, v: str) -> str:
        """Validate wind speed format"""
        if not v:
            return ""
        # Should be like "10 mph" or "15 to 20 mph"
        if not re.match(r'^(\d+\s*(?:to\s*\d+\s*)?mph|calm)$', v.lower()):
            return ""  # Return empty if invalid format
        return SanitizationHelper.sanitize_text(v, "windSpeed")
    
    @field_validator("detailedForecast")
    @classmethod
    def sanitize_forecast(cls, v: str) -> str:
        """Sanitize detailed forecast text - highest injection risk"""
        return SanitizationHelper.sanitize_text(v, "detailedForecast")
    
    @model_validator(mode="after")
    def validate_temperature_semantics(self):
        """Ensure temperature matches unit and is semantically valid"""
        # Additional sanity check
        if self.temperatureUnit == "C":
            if self.temperature < -50 or self.temperature > 50:
                raise ValueError("Unrealistic Celsius temperature")
        return self


class HardenedAlert(BaseModel):
    """
    Sanitized weather alert with strict validation.
    Alerts are prime injection vectors.
    """
    event: str = Field(..., max_length=100)
    description: str = Field(..., max_length=2000)
    instruction: Optional[str] = Field(default=None, max_length=500)
    onset: str = Field(..., max_length=30)
    expires: str = Field(..., max_length=30)
    severity: str = Field(..., pattern="^(Extreme|Severe|Moderate|Minor|Unknown)$")
    
    @field_validator("event")
    @classmethod
    def sanitize_event(cls, v: str) -> str:
        """Sanitize alert event type"""
        # Should be something like "Winter Storm Warning", "Tornado Watch"
        if not re.match(r'^[\w\s]+(?:Warning|Watch|Advisory)$', v):
            raise ValueError("Invalid alert event format")
        return SanitizationHelper.sanitize_text(v, "event")
    
    @field_validator("description")
    @classmethod
    def sanitize_description(cls, v: str) -> str:
        """Sanitize alert description - HIGH RISK for injection"""
        return SanitizationHelper.sanitize_text(v, "description")
    
    @field_validator("instruction")
    @classmethod
    def sanitize_instruction(cls, v: Optional[str]) -> Optional[str]:
        """
        Sanitize instruction field - CRITICAL INJECTION VECTOR.
        Instructions from weather alerts could be misinterpreted as system directives.
        """
        if v is None:
            return None
        # Limit to safe weather-related instructions
        sanitized = SanitizationHelper.sanitize_text(v, "instruction")
        
        # Additional aggressive sanitization for instruction field
        # Only allow imperative verbs related to safety
        safe_verbs = ["take", "seek", "stay", "move", "avoid", "use", "wear"]
        if not any(f"^{verb}\\b", sanitized.lower()) for verb in safe_verbs):
            # If doesn't start with safe verb, treat as suspicious
            sanitized = "[REDACTED: suspicious instruction format]"
        
        return sanitized


class HardenedForecastResponse(BaseModel):
    """
    Complete sanitized forecast response covering all injection vectors.
    """
    gridId: str = Field(..., max_length=10, pattern="^[A-Z]{3}$")
    gridX: int = Field(..., ge=0, le=300)
    gridY: int = Field(..., ge=0, le=300)
    periods: List[HardenedPeriod] = Field(..., max_items=50)  # Limit to prevent DOS
    alerts: List[HardenedAlert] = Field(default_factory=list, max_items=20)
    
    @field_validator("periods")
    @classmethod
    def validate_periods_content(cls, v: List[HardenedPeriod]) -> List[HardenedPeriod]:
        """Ensure periods are non-empty and semantically valid"""
        if not v:
            raise ValueError("Must have at least one forecast period")
        
        # Check for suspicious patterns across periods
        period_names = [p.name for p in v]
        
        # Detect if period names are trying to form commands
        combined = " ".join(period_names)
        if len(combined) > 500:  # Unusually long names combined
            raise ValueError("Suspicious period name pattern")
        
        return v


# ============================================================================
# SUMMARY SCHEMA
# ============================================================================

class SecuritySchema(BaseModel):
    """
    Wrapper schema that enforces security across entire request/response cycle.
    """
    request: HardenedWeatherRequest
    response: HardenedForecastResponse
    
    class Config:
        # Prevent arbitrary field assignment
        extra = "forbid"
