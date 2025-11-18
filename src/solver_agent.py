"""CVE Solver Agent for fixing individual vulnerabilities."""

import json
import os
import uuid
from typing import Dict, Any, Optional

from pydantic import SecretStr
from openhands.sdk import LLM, Agent, Conversation, RemoteWorkspace
from openhands.tools.preset.default import get_default_tools

from config.config import Config


class CVESolver:
    """CVE Solver for fixing individual vulnerabilities."""
    
    def __init__(self, config: Config, agent_id: str, workspace: RemoteWorkspace):
        self.config = config
        self.agent_id = agent_id
        self.workspace = workspace
        self.llm = LLM(
            usage_id=f"cve_solver_{agent_id}",
            model=config.llm_model,
            api_key=SecretStr(config.llm_api_key) if config.llm_api_key else None,
            base_url=config.llm_base_url,
        )
        
    def solve_vulnerability(self, vulnerability: Dict[str, Any], repo_url: str, port_offset: int = 0, activity_callback=None) -> Dict[str, Any]:
        """
        Attempt to fix a specific vulnerability.
        
        Args:
            vulnerability: Vulnerability data from scanner
            repo_url: Git URL of the repository
            port_offset: Port offset (unused with shared workspace)
            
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
        
        # Create unique directory for this solver
        solver_dir = f"/workspace/solver_{self.agent_id}_{uuid.uuid4().hex[:8]}"
        repo_dir = f"{solver_dir}/repo"
        
        try:
            # Create solver directory
            if activity_callback:
                activity_callback("Setting up workspace")
            self.workspace.execute_command(f"mkdir -p {solver_dir}")
            
            # Clone repository to workspace
            if activity_callback:
                activity_callback("Cloning repository")
            github_token = os.getenv('GITHUB_TOKEN')
            if github_token and 'github.com' in repo_url:
                # Use token for GitHub repositories
                if repo_url.startswith('https://github.com/'):
                    auth_url = repo_url.replace('https://github.com/', f'https://{github_token}@github.com/')
                else:
                    auth_url = repo_url
                clone_result = self.workspace.execute_command(f"cd {solver_dir} && git clone {auth_url} repo")
            else:
                # Clone without authentication for public repos
                clone_result = self.workspace.execute_command(f"cd {solver_dir} && git clone {repo_url} repo")
            
            if clone_result.exit_code != 0:
                print(f"Failed to clone repository: {clone_result.stderr}")
                result["error"] = f"Failed to clone repository: {clone_result.stderr}"
                return result
            
            # Create agent with default tools
            if activity_callback:
                activity_callback("Initializing AI agent")
            agent = Agent(
                llm=self.llm,
                tools=get_default_tools(enable_browser=False),
            )
            
            conversation = Conversation(
                agent=agent,
                workspace=self.workspace,
                visualizer=None,
            )
            
            # Set up environment variables for the agent
            github_token = os.getenv('GITHUB_TOKEN')
            if github_token:
                self.workspace.execute_command(f"export GITHUB_TOKEN={github_token}")
            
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
            1. Analyze the vulnerability in the repository at {repo_dir}
            2. Implement the most appropriate fix (update dependencies, patch code, etc.)
            3. Verify the fix doesn't break existing functionality
            4. Document the changes made
            5. Create a summary of the fix in {solver_dir}/fix_summary.txt
            6. Create a pull request with your changes
            
            **Important guidelines:**
            - Make minimal, targeted changes
            - Preserve existing functionality
            - Update package.json, requirements.txt, or similar dependency files as needed
            - Test changes when possible
            - If the fix requires manual intervention, document the steps needed
            
            **Pull Request Requirements:**
            - Create a new branch named "fix-{vulnerability.get('id', 'cve').lower()}"
            - Commit your changes with a descriptive message
            - Push the branch to the remote repository
            - Create a pull request with:
              - Title: "Fix {vulnerability.get('id', 'CVE')}: {vulnerability.get('title', 'Security vulnerability')}"
              - Description: Include vulnerability details, changes made, and testing notes
            
            **Git Configuration:**
            - The repository is already cloned at {repo_dir}
            - GITHUB_TOKEN environment variable is available for authentication
            - Configure git user: git config user.name "CVE-Fix-Bot" && git config user.email "cve-fix-bot@security.local"
            - Use authenticated URLs for pushing: git remote set-url origin https://$GITHUB_TOKEN@github.com/owner/repo.git
            
            Focus on practical, implementable solutions. If you cannot fully automate the fix, 
            provide clear instructions for manual remediation.
            
            You are working in directory: {solver_dir}
            Repository to fix: {repo_dir}
            """
            
            if activity_callback:
                activity_callback("Analyzing vulnerability and implementing fix")
            conversation.send_message(fix_message)
            conversation.run()
            
            # Try to get the fix summary
            if activity_callback:
                activity_callback("Generating fix summary and creating PR")
            try:
                result_cmd = self.workspace.execute_command(f"cat {solver_dir}/fix_summary.txt")
                if result_cmd.exit_code == 0:
                    result["fix_summary"] = result_cmd.stdout
                    result["status"] = "completed"
                else:
                    raise Exception("Fix summary file not found")
            except Exception:
                # Ask agent to provide summary directly
                if activity_callback:
                    activity_callback("Requesting fix summary from agent")
                conversation.send_message(
                    "Please provide a brief summary of the changes you made to fix this vulnerability."
                )
                conversation.run()
                result["status"] = "completed_no_summary"
            
            # Final step - ensure PR creation
            if activity_callback:
                activity_callback("Finalizing pull request")
            conversation.send_message(
                f"Please ensure you have created a pull request for your fix. If you haven't already, please:\n"
                f"1. Create and checkout a new branch named 'fix-{vulnerability.get('id', 'cve').lower()}'\n"
                f"2. Commit your changes with a descriptive message\n"
                f"3. Push the branch to the remote repository\n"
                f"4. Create a pull request with title 'Fix {vulnerability.get('id', 'CVE')}: {vulnerability.get('title', 'Security vulnerability')}'"
            )
            conversation.run()
                    
        except Exception as e:
            result["error"] = str(e)
            result["status"] = "failed"
        finally:
            # Clean up solver directory
            try:
                self.workspace.execute_command(f"rm -rf {solver_dir}")
            except Exception:
                pass
            
        return result


class ParallelCVESolver:
    """Manages multiple CVE solver agents running in parallel."""
    
    def __init__(self, config: Config, workspace: RemoteWorkspace):
        self.config = config
        self.workspace = workspace
        
    def solve_vulnerabilities(self, vulnerabilities: list, repo_url: str) -> list:
        """
        Solve multiple vulnerabilities in parallel.
        
        Args:
            vulnerabilities: List of vulnerability dictionaries
            repo_url: Git URL of the repository
            
        Returns:
            List of fix results
        """
        import concurrent.futures
        import threading
        import time
        
        results = []
        completed_count = 0
        total_count = len(vulnerabilities)
        
        # Status tracking with agent activities
        status_lock = threading.Lock()
        agent_activities = {}  # agent_id -> latest_activity
        
        def update_status():
            """Print status updates every few seconds."""
            while completed_count < total_count:
                time.sleep(self.config.status_update_interval)
                with status_lock:
                    print(f"CVE Remediation Progress: {completed_count}/{total_count} completed")
                    # Show agent activities
                    if agent_activities:
                        print("Agent Activities:")
                        for agent_id, activity in agent_activities.items():
                            status_icon = "🔧" if activity["status"] == "working" else "✅" if activity["status"] == "completed" else "❌"
                            print(f"  {status_icon} {agent_id}: {activity['action']} ({activity['cve_id']})")
        
        # Start status update thread
        status_thread = threading.Thread(target=update_status, daemon=True)
        status_thread.start()
        
        def solve_single_vulnerability(vuln_data):
            """Solve a single vulnerability."""
            vuln, index = vuln_data
            agent_id = f"solver_{index}"
            cve_id = vuln.get('id', 'unknown')
            
            # Update agent activity - starting
            with status_lock:
                agent_activities[agent_id] = {
                    "status": "working",
                    "action": "Starting vulnerability analysis",
                    "cve_id": cve_id
                }
            
            solver = CVESolver(self.config, agent_id, self.workspace)
            
            # Create a wrapper to track progress
            def update_activity(action):
                with status_lock:
                    agent_activities[agent_id] = {
                        "status": "working",
                        "action": action,
                        "cve_id": cve_id
                    }
            
            # Pass the activity callback to track progress
            result = solver.solve_vulnerability(vuln, repo_url, port_offset=index, activity_callback=update_activity)
            
            nonlocal completed_count
            with status_lock:
                completed_count += 1
                agent_activities[agent_id] = {
                    "status": "completed" if result.get("status") in ["completed", "completed_no_summary"] else "failed",
                    "action": "Finished" if result.get("status") in ["completed", "completed_no_summary"] else "Failed",
                    "cve_id": cve_id
                }
                print(f"Completed vulnerability {cve_id} ({completed_count}/{total_count})")
            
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
    from openhands.sdk import RemoteWorkspace
    
    config = Config.from_env()
    workspace = RemoteWorkspace(host="http://localhost:8000", working_dir="/workspace")
    
    # Example vulnerability for testing
    test_vuln = {
        "id": "CVE-2023-TEST",
        "severity": "HIGH",
        "title": "Test vulnerability",
        "description": "This is a test vulnerability",
        "affected_files": ["package.json"],
        "fix_recommendation": "Update dependency to latest version"
    }
    
    solver = CVESolver(config, "test_solver", workspace)
    result = solver.solve_vulnerability(test_vuln, "https://github.com/example/repo.git")
    print(json.dumps(result, indent=2))