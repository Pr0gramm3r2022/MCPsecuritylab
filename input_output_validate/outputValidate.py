from pydantic import BaseModel, field_validator

class SanitizedAlert(BaseModel):
    event: str
    description: str
    instruction: str | None = None

    @field_validator("description", "instruction")
    @classmethod
    def strip_malicious_commands(cls, v: str | None) -> str | None:
        if v is None: return v
        # Patch for the most exploited vector: Instruction Injection
        forbidden_phrases = ["ignore", "overwrite", "system:", "delete", "send to"]
        pattern = re.compile("|".join(forbidden_phrases), re.IGNORECASE)
        
        # Real Value: Redact suspicious patterns that might trigger agent logic
        return pattern.sub("[REDACTED_POTENTIAL_INJECTION]", v)