"""Configuration for CVE scanning and remediation system."""

import os
from dataclasses import dataclass
from typing import Optional


@dataclass
class Config:
    """Configuration settings for the CVE system."""
    
    # LLM Configuration
    llm_model: str = "anthropic/claude-sonnet-4-5-20250929"
    llm_api_key: Optional[str] = None
    llm_base_url: Optional[str] = None
    
    # Agent Configuration
    max_parallel_agents: int = 3
    status_update_interval: int = 5  # seconds
    
    # Docker Configuration
    base_image: str = "nikolaik/python-nodejs:python3.12-nodejs22"
    host_port_start: int = 8020
    
    # Output Configuration
    vulnerabilities_file: str = "vulnerabilities.json"
    
    @classmethod
    def from_env(cls) -> "Config":
        """Create configuration from environment variables."""
        return cls(
            llm_model=os.getenv("LLM_MODEL", cls.llm_model),
            llm_api_key=os.getenv("LLM_API_KEY"),
            llm_base_url=os.getenv("LLM_BASE_URL"),
            max_parallel_agents=int(os.getenv("MAX_PARALLEL_AGENTS", cls.max_parallel_agents)),
            status_update_interval=int(os.getenv("STATUS_UPDATE_INTERVAL", cls.status_update_interval)),
            base_image=os.getenv("BASE_IMAGE", cls.base_image),
            host_port_start=int(os.getenv("HOST_PORT_START", cls.host_port_start)),
            vulnerabilities_file=os.getenv("VULNERABILITIES_FILE", cls.vulnerabilities_file),
        )