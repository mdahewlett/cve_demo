"""CVE Scanner Agent using Trivy."""

import json
import os
import shutil
import uuid
from pathlib import Path
from typing import Dict, List, Any

from pydantic import SecretStr
from openhands.sdk import LLM, Agent, Conversation, RemoteWorkspace
from openhands.tools.preset.default import get_default_tools

from config.config import Config


class CVEScanner:
    """CVE Scanner using Trivy in a remote workspace."""
    
    def __init__(self, config: Config, workspace: RemoteWorkspace):
        self.config = config
        self.workspace = workspace
        self.llm = LLM(
            usage_id="cve_scanner",
            model=config.llm_model,
            api_key=SecretStr(config.llm_api_key) if config.llm_api_key else None,
            base_url=config.llm_base_url,
        )
        
    def scan_repository(self, repo_url: str) -> List[Dict[str, Any]]:
        """
        Scan a repository for CVEs using Trivy and return structured vulnerability data.
        
        Args:
            repo_url: Git URL of the repository to scan
            
        Returns:
            List of vulnerability dictionaries
        """
        vulnerabilities = []
        
        # Create unique directory for this scanner
        scanner_dir = f"/workspace/scanner_{uuid.uuid4().hex[:8]}"
        repo_dir = f"{scanner_dir}/repo"
        
        try:
            # Create scanner directory
            self.workspace.execute_command(f"mkdir -p {scanner_dir}")
            
            # Clone repository to workspace
            github_token = os.getenv('GITHUB_TOKEN')
            if github_token and 'github.com' in repo_url:
                # Use token for GitHub repositories
                if repo_url.startswith('https://github.com/'):
                    auth_url = repo_url.replace('https://github.com/', f'https://{github_token}@github.com/')
                else:
                    auth_url = repo_url
                clone_result = self.workspace.execute_command(f"cd {scanner_dir} && git clone {auth_url} repo")
            else:
                # Clone without authentication for public repos
                clone_result = self.workspace.execute_command(f"cd {scanner_dir} && git clone {repo_url} repo")
            
            if clone_result.exit_code != 0:
                print(f"Failed to clone repository: {clone_result.stderr}")
                return []
            
            # Create agent with default tools
            agent = Agent(
                llm=self.llm,
                tools=get_default_tools(enable_browser=False),
            )
            
            conversation = Conversation(
                agent=agent,
                workspace=self.workspace,
                visualizer=None,
            )
            
            # Send scanning instructions to the agent
            scan_message = f"""
            You are a CVE scanner agent. Your task is to:
            
            1. Install Trivy (a vulnerability scanner) in this environment
            2. Scan the repository at {repo_dir} for vulnerabilities using Trivy
            3. Parse the Trivy output and extract vulnerability information
            4. Create a JSON file at {scanner_dir}/{self.config.vulnerabilities_file} with the results
            
            IMPORTANT: You MUST create the file {scanner_dir}/{self.config.vulnerabilities_file} with a JSON array of vulnerabilities.
            
            The JSON format should be:
            [
              {{
                "id": "CVE-YYYY-NNNN",
                "severity": "HIGH|MEDIUM|LOW|CRITICAL",
                "title": "Brief vulnerability title",
                "description": "Detailed description of the vulnerability",
                "affected_files": ["path/to/file1", "path/to/file2"],
                "fix_recommendation": "How to fix this vulnerability"
              }}
            ]
            
            Steps to follow:
            1. Run: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
            2. Run: trivy fs --format json --output trivy-report.json {repo_dir}
            3. Parse the trivy-report.json file to extract vulnerabilities
            4. Convert to the required format and save to {scanner_dir}/{self.config.vulnerabilities_file}
            5. If no vulnerabilities found, create an empty array: []
            
            Focus on actionable vulnerabilities that can be fixed by updating dependencies or code changes.
            
            You are working in directory: {scanner_dir}
            Repository to scan: {repo_dir}
            """
            
            # Run the conversation (now silent due to SilentVisualizer)
            conversation.send_message(scan_message)
            conversation.run()
            
            # Debug: List files in scanner directory
            try:
                files_result = self.workspace.execute_command(f"ls -la {scanner_dir}/")
                print(f"Files in scanner directory: {files_result}")
            except Exception as e:
                print(f"Could not list scanner directory: {e}")
            
            # Retrieve the vulnerabilities file
            try:
                result = self.workspace.execute_command(f"cat {scanner_dir}/{self.config.vulnerabilities_file}")
                if result.exit_code == 0:
                    vulnerabilities = json.loads(result.stdout)
                    print(f"Successfully loaded {len(vulnerabilities)} vulnerabilities from file")
                else:
                    raise Exception(f"Failed to read file: {result.stderr}")
            except Exception as e:
                print(f"Error reading vulnerabilities file: {e}")
                
                # Check if there are any JSON files in the directory
                try:
                    json_files = self.workspace.execute_command(f"find {scanner_dir} -name '*.json' -type f")
                    print(f"JSON files found: {json_files}")
                    
                    # Try to read any trivy report files
                    trivy_files = self.workspace.execute_command(f"find {scanner_dir} -name '*trivy*' -type f")
                    print(f"Trivy files found: {trivy_files}")
                except Exception:
                    pass
                
                # Fallback: ask agent to provide the results directly
                conversation.send_message(
                    f"The vulnerabilities.json file was not created at {scanner_dir}/{self.config.vulnerabilities_file}. Please create this file now with the vulnerability scan results as a JSON array. Use this exact format: [{{'id': 'CVE-YYYY-NNNN', 'severity': 'HIGH', 'title': 'Vulnerability title', 'description': 'Description', 'affected_files': ['file.json'], 'fix_recommendation': 'Update package'}}]. If no vulnerabilities were found, create an empty array: []"
                )
                conversation.run()
                
                # Try to read the file again after the second attempt
                try:
                    result = self.workspace.execute_command(f"cat {scanner_dir}/{self.config.vulnerabilities_file}")
                    if result.exit_code == 0:
                        vulnerabilities = json.loads(result.stdout)
                        print(f"Successfully loaded {len(vulnerabilities)} vulnerabilities from file after retry")
                    else:
                        raise Exception(f"Failed to read file: {result.stderr}")
                except Exception as retry_error:
                    print(f"Still could not read vulnerabilities file after retry: {retry_error}")
                    vulnerabilities = []
                
        finally:
            # Clean up scanner directory
            try:
                self.workspace.execute_command(f"rm -rf {scanner_dir}")
            except Exception:
                pass
                
        return vulnerabilities
    
    def save_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]], output_path: str):
        """Save vulnerabilities to a JSON file."""
        with open(output_path, 'w') as f:
            json.dump(vulnerabilities, f, indent=2)
        print(f"Saved {len(vulnerabilities)} vulnerabilities to {output_path}")


if __name__ == "__main__":
    # Test the scanner
    from openhands.sdk import RemoteWorkspace
    
    config = Config.from_env()
    workspace = RemoteWorkspace(host="http://localhost:8000", working_dir="/workspace")
    scanner = CVEScanner(config, workspace)
    
    # Scan a test repository
    vulnerabilities = scanner.scan_repository("https://github.com/example/repo.git")
    scanner.save_vulnerabilities(vulnerabilities, config.vulnerabilities_file)