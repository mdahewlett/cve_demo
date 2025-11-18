"""CVE Solver Agent for fixing individual vulnerabilities."""

import json
import os
import platform
from typing import Dict, Any, Optional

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


class CVESolver:
    """CVE Solver for fixing individual vulnerabilities."""
    
    def __init__(self, config: Config, agent_id: str):
        self.config = config
        self.agent_id = agent_id
        self.llm = LLM(
            usage_id=f"cve_solver_{agent_id}",
            model=config.llm_model,
            api_key=SecretStr(config.llm_api_key) if config.llm_api_key else None,
            base_url=config.llm_base_url,
        )
        
    def solve_vulnerability(self, vulnerability: Dict[str, Any], repo_path: str, port_offset: int = 0) -> Dict[str, Any]:
        """
        Attempt to fix a specific vulnerability.
        
        Args:
            vulnerability: Vulnerability data from scanner
            repo_path: Path to the repository
            port_offset: Port offset for Docker workspace
            
        Returns:
            Dictionary with fix results
        """
        result = {
            "vulnerability_id": vulnerability.get("id", "unknown"),
            "agent_id": self.agent_id,
            "status": "failed",
            "changes_made": [],
            "error": None,
            "fix_summary": ""
        }
        
        try:
            with DockerWorkspace(
                base_image=self.config.base_image,
                host_port=self.config.host_port_start + port_offset,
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
                
                # Create fix instructions
                fix_message = f"""
                You are a CVE remediation specialist. Your task is to fix the following vulnerability:
                
                **Vulnerability Details:**
                - ID: {vulnerability.get('id', 'N/A')}
                - Severity: {vulnerability.get('severity', 'N/A')}
                - Title: {vulnerability.get('title', 'N/A')}
                - Description: {vulnerability.get('description', 'N/A')}
                - Affected Files: {vulnerability.get('affected_files', [])}
                - Fix Recommendation: {vulnerability.get('fix_recommendation', 'N/A')}
                
                **Your objectives:**
                1. Analyze the vulnerability in the repository at /workspace/repo
                2. Implement the most appropriate fix (update dependencies, patch code, etc.)
                3. Verify the fix doesn't break existing functionality
                4. Document the changes made
                5. Create a summary of the fix in /workspace/fix_summary.txt
                
                **Important guidelines:**
                - Make minimal, targeted changes
                - Preserve existing functionality
                - Update package.json, requirements.txt, or similar dependency files as needed
                - Test changes when possible
                - If the fix requires manual intervention, document the steps needed
                
                Focus on practical, implementable solutions. If you cannot fully automate the fix, 
                provide clear instructions for manual remediation.
                """
                
                conversation.send_message(fix_message)
                conversation.run()
                
                # Try to get the fix summary
                try:
                    fix_summary = workspace.read_file("/workspace/fix_summary.txt")
                    result["fix_summary"] = fix_summary
                    result["status"] = "completed"
                except Exception:
                    # Ask agent to provide summary directly
                    conversation.send_message(
                        "Please provide a brief summary of the changes you made to fix this vulnerability."
                    )
                    conversation.run()
                    result["status"] = "completed_no_summary"
                
                # Copy back any changes to the original repository
                try:
                    workspace.copy_from("/workspace/repo", repo_path)
                    result["changes_made"].append("Repository files updated")
                except Exception as e:
                    result["error"] = f"Failed to copy changes back: {str(e)}"
                    
        except Exception as e:
            result["error"] = str(e)
            result["status"] = "failed"
            
        return result


class ParallelCVESolver:
    """Manages multiple CVE solver agents running in parallel."""
    
    def __init__(self, config: Config):
        self.config = config
        
    def solve_vulnerabilities(self, vulnerabilities: list, repo_path: str) -> list:
        """
        Solve multiple vulnerabilities in parallel.
        
        Args:
            vulnerabilities: List of vulnerability dictionaries
            repo_path: Path to the repository
            
        Returns:
            List of fix results
        """
        import concurrent.futures
        import threading
        import time
        
        results = []
        completed_count = 0
        total_count = len(vulnerabilities)
        
        # Status tracking
        status_lock = threading.Lock()
        
        def update_status():
            """Print status updates every few seconds."""
            while completed_count < total_count:
                time.sleep(self.config.status_update_interval)
                with status_lock:
                    print(f"CVE Remediation Progress: {completed_count}/{total_count} completed")
        
        # Start status update thread
        status_thread = threading.Thread(target=update_status, daemon=True)
        status_thread.start()
        
        def solve_single_vulnerability(vuln_data):
            """Solve a single vulnerability."""
            vuln, index = vuln_data
            solver = CVESolver(self.config, f"solver_{index}")
            result = solver.solve_vulnerability(vuln, repo_path, port_offset=index)
            
            nonlocal completed_count
            with status_lock:
                completed_count += 1
                print(f"Completed vulnerability {vuln.get('id', 'unknown')} ({completed_count}/{total_count})")
            
            return result
        
        # Execute in parallel with limited concurrency
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.config.max_parallel_agents) as executor:
            # Submit all tasks
            future_to_vuln = {
                executor.submit(solve_single_vulnerability, (vuln, i)): vuln 
                for i, vuln in enumerate(vulnerabilities)
            }
            
            # Collect results
            for future in concurrent.futures.as_completed(future_to_vuln):
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    vuln = future_to_vuln[future]
                    results.append({
                        "vulnerability_id": vuln.get("id", "unknown"),
                        "status": "failed",
                        "error": str(e),
                        "changes_made": [],
                        "fix_summary": ""
                    })
        
        print(f"All CVE remediation tasks completed: {len(results)} results")
        return results


if __name__ == "__main__":
    # Test the solver
    config = Config.from_env()
    
    # Example vulnerability for testing
    test_vuln = {
        "id": "CVE-2023-TEST",
        "severity": "HIGH",
        "title": "Test vulnerability",
        "description": "This is a test vulnerability",
        "affected_files": ["package.json"],
        "fix_recommendation": "Update dependency to latest version"
    }
    
    solver = CVESolver(config, "test_solver")
    result = solver.solve_vulnerability(test_vuln, ".")
    print(json.dumps(result, indent=2))