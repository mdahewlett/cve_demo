"""CVE Scanner Agent using Trivy."""

import json
from typing import Dict, List, Any

from openhands.sdk import RemoteWorkspace

from config.config import Config
from src.agents.base_agent import BaseAgent


class CVEScanner(BaseAgent):
    """CVE Scanner using Trivy in a remote workspace."""
    
    def __init__(self, config: Config, workspace: RemoteWorkspace):
        super().__init__(config, "scanner", workspace)
        # Override the usage_id for scanner-specific tracking
        self.llm.usage_id = "cve_scanner"
        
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
        scanner_dir = self.create_workspace_directory("scanner")
        repo_dir = f"{scanner_dir}/repo"
        
        try:
            # Clone repository to workspace
            if not self.clone_repository(repo_url, repo_dir):
                print(f"Failed to clone repository")
                return []
            
            # Create agent with default tools
            agent, conversation = self.create_agent_conversation()
            
            # Send scanning instructions to the agent
            scan_message = self.prompt_manager.get_scanner_main_prompt(
                repo_dir=repo_dir,
                scanner_dir=scanner_dir,
                vulnerabilities_file=self.config.vulnerabilities_file
            )
            
            # Run the conversation (now silent due to SilentVisualizer)
            conversation.send_message(scan_message)
            conversation.run()
            
            # Debug: List files in scanner directory
            self._debug_scanner_directory(scanner_dir)
            
            # Retrieve the vulnerabilities file
            vulnerabilities = self._retrieve_vulnerabilities(scanner_dir, conversation)
                
        finally:
            # Clean up scanner directory
            self.cleanup_directory(scanner_dir)
                
        return vulnerabilities
    
    def _debug_scanner_directory(self, scanner_dir: str):
        """Debug helper to list files in scanner directory."""
        try:
            files_result = self.workspace.execute_command(f"ls -la {scanner_dir}/")
            print(f"Files in scanner directory: {files_result}")
        except Exception as e:
            print(f"Could not list scanner directory: {e}")
    
    def _retrieve_vulnerabilities(self, scanner_dir: str, conversation) -> List[Dict[str, Any]]:
        """Retrieve vulnerabilities from the scanner output."""
        try:
            result = self.workspace.execute_command(f"cat {scanner_dir}/{self.config.vulnerabilities_file}")
            if result.exit_code == 0:
                vulnerabilities = json.loads(result.stdout)
                print(f"Successfully loaded {len(vulnerabilities)} vulnerabilities from file")
                return vulnerabilities
            else:
                raise Exception(f"Failed to read file: {result.stderr}")
        except Exception as e:
            print(f"Error reading vulnerabilities file: {e}")
            
            # Check if there are any JSON files in the directory
            self._debug_json_files(scanner_dir)
            
            # Fallback: ask agent to provide the results directly
            return self._fallback_vulnerability_retrieval(scanner_dir, conversation)
    
    def _debug_json_files(self, scanner_dir: str):
        """Debug helper to find JSON and trivy files."""
        try:
            json_files = self.workspace.execute_command(f"find {scanner_dir} -name '*.json' -type f")
            print(f"JSON files found: {json_files}")
            
            # Try to read any trivy report files
            trivy_files = self.workspace.execute_command(f"find {scanner_dir} -name '*trivy*' -type f")
            print(f"Trivy files found: {trivy_files}")
        except Exception:
            pass
    
    def _fallback_vulnerability_retrieval(self, scanner_dir: str, conversation) -> List[Dict[str, Any]]:
        """Fallback method to retrieve vulnerabilities when initial attempt fails."""
        fallback_message = self.prompt_manager.get_scanner_fallback_prompt(
            scanner_dir=scanner_dir,
            vulnerabilities_file=self.config.vulnerabilities_file
        )
        conversation.send_message(fallback_message)
        conversation.run()
        
        # Try to read the file again after the second attempt
        try:
            result = self.workspace.execute_command(f"cat {scanner_dir}/{self.config.vulnerabilities_file}")
            if result.exit_code == 0:
                vulnerabilities = json.loads(result.stdout)
                print(f"Successfully loaded {len(vulnerabilities)} vulnerabilities from file after retry")
                return vulnerabilities
            else:
                raise Exception(f"Failed to read file: {result.stderr}")
        except Exception as retry_error:
            print(f"Still could not read vulnerabilities file after retry: {retry_error}")
            return []
    
    def save_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]], output_path: str):
        """Save vulnerabilities to a JSON file."""
        with open(output_path, 'w') as f:
            json.dump(vulnerabilities, f, indent=2)
        print(f"Saved {len(vulnerabilities)} vulnerabilities to {output_path}")