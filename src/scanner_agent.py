"""CVE Scanner Agent using Trivy."""

import json
import os
import platform
from pathlib import Path
from typing import Dict, List, Any

from pydantic import SecretStr
from openhands.sdk import LLM, Agent, Conversation
from openhands.tools.preset.default import get_default_tools
from openhands.workspace import DockerWorkspace

from config.config import Config


def detect_platform():
    """Detects the correct Docker platform string."""
    machine = platform.machine().lower()
    if "arm" in machine or "aarch64" in machine:
        return "linux/arm64"
    return "linux/amd64"


class CVEScanner:
    """CVE Scanner using Trivy in a Docker workspace."""
    
    def __init__(self, config: Config):
        self.config = config
        self.llm = LLM(
            usage_id="cve_scanner",
            model=config.llm_model,
            api_key=SecretStr(config.llm_api_key) if config.llm_api_key else None,
            base_url=config.llm_base_url,
        )
        
    def scan_repository(self, repo_path: str) -> List[Dict[str, Any]]:
        """
        Scan a repository for CVEs using Trivy and return structured vulnerability data.
        
        Args:
            repo_path: Path to the repository to scan
            
        Returns:
            List of vulnerability dictionaries
        """
        vulnerabilities = []
        
        with DockerWorkspace(
            base_image=self.config.base_image,
            host_port=self.config.host_port_start,
            platform=detect_platform(),
        ) as workspace:
            
            # Create agent with default tools
            agent = Agent(
                llm=self.llm,
                tools=get_default_tools(enable_browser=False),
            )
            
            conversation = Conversation(
                agent=agent,
                workspace=workspace,
            )
            
            # Copy repository to workspace
            if os.path.exists(repo_path):
                workspace.copy_to(repo_path, "/workspace/repo")
            
            # Send scanning instructions to the agent
            scan_message = f"""
            You are a CVE scanner agent. Your task is to:
            
            1. Install Trivy (a vulnerability scanner) in this environment
            2. Scan the repository at /workspace/repo for vulnerabilities
            3. Generate a JSON report with vulnerability details
            4. Save the results to /workspace/{self.config.vulnerabilities_file}
            
            The JSON output should contain an array of vulnerability objects, each with:
            - id: CVE identifier
            - severity: vulnerability severity (CRITICAL, HIGH, MEDIUM, LOW)
            - title: brief description
            - description: detailed description
            - affected_files: list of affected files/packages
            - fix_recommendation: suggested fix if available
            
            Focus on actionable vulnerabilities that can be fixed by updating dependencies or code changes.
            """
            
            conversation.send_message(scan_message)
            conversation.run()
            
            # Retrieve the vulnerabilities file
            try:
                result = workspace.read_file(f"/workspace/{self.config.vulnerabilities_file}")
                vulnerabilities = json.loads(result)
            except Exception as e:
                print(f"Error reading vulnerabilities file: {e}")
                # Fallback: ask agent to provide the results directly
                conversation.send_message(
                    "Please provide the vulnerability scan results as a JSON array in your response."
                )
                conversation.run()
                
        return vulnerabilities
    
    def save_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]], output_path: str):
        """Save vulnerabilities to a JSON file."""
        with open(output_path, 'w') as f:
            json.dump(vulnerabilities, f, indent=2)
        print(f"Saved {len(vulnerabilities)} vulnerabilities to {output_path}")


if __name__ == "__main__":
    # Test the scanner
    config = Config.from_env()
    scanner = CVEScanner(config)
    
    # Scan current directory
    vulnerabilities = scanner.scan_repository(".")
    scanner.save_vulnerabilities(vulnerabilities, config.vulnerabilities_file)