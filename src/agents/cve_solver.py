"""CVE Solver Agent for fixing individual vulnerabilities."""

import threading
import time
from typing import Dict, Any, Optional

from openhands.sdk import RemoteWorkspace

from config.config import Config
from src.agents.base_agent import BaseAgent
from src.utils.activity_tracker import get_latest_action_description


class CVESolver(BaseAgent):
    """CVE Solver for fixing individual vulnerabilities."""
    
    def __init__(self, config: Config, agent_id: str, workspace: RemoteWorkspace):
        super().__init__(config, agent_id, workspace)
        # Override the usage_id for solver-specific tracking
        self.llm.usage_id = f"cve_solver_{agent_id}"
        
    def solve_vulnerability(self, vulnerability: Dict[str, Any], repo_url: str, port_offset: int = 0, activity_callback=None) -> Dict[str, Any]:
        """
        Attempt to fix a specific vulnerability.
        
        Args:
            vulnerability: Vulnerability data from scanner
            repo_url: Git URL of the repository
            port_offset: Port offset (unused with shared workspace)
            activity_callback: Callback function for activity updates
            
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
        solver_dir = self.create_workspace_directory("solver")
        repo_dir = f"{solver_dir}/repo"
        
        try:
            # Set up workspace
            if activity_callback:
                activity_callback("Setting up workspace")
            
            # Clone repository to workspace
            if activity_callback:
                activity_callback("Cloning repository")
            
            if not self.clone_repository(repo_url, repo_dir):
                result["error"] = "Failed to clone repository"
                return result
            
            # Create agent with default tools
            if activity_callback:
                activity_callback("Initializing AI agent")
            
            agent, conversation = self.create_agent_conversation()
            
            # Set up environment variables for the agent
            self.setup_git_environment()
            
            # Create fix instructions
            fix_message = self.prompt_manager.get_solver_main_prompt(
                vulnerability=vulnerability,
                repo_dir=repo_dir,
                solver_dir=solver_dir
            )
            
            if activity_callback:
                activity_callback("Analyzing vulnerability and implementing fix")
            conversation.send_message(fix_message)
            
            # Run with periodic activity updates
            self._run_with_activity_updates(conversation, activity_callback)
            
            # Try to get the fix summary
            if activity_callback:
                activity_callback("Generating fix summary and creating PR")
            
            result = self._get_fix_summary(conversation, solver_dir, result, activity_callback)
            
            # Final step - ensure PR creation
            self._finalize_pull_request(conversation, vulnerability, activity_callback)
                    
        except Exception as e:
            result["error"] = str(e)
            result["status"] = "failed"
        finally:
            # Clean up solver directory
            self.cleanup_directory(solver_dir)
            
        return result
    
    def _run_with_activity_updates(self, conversation, activity_callback):
        """Run conversation with periodic activity updates."""
        if not activity_callback:
            conversation.run()
            return
        
        # Flag to stop the activity updater
        stop_activity_updates = threading.Event()
        
        def update_activity():
            """Periodically update activity with latest action."""
            while not stop_activity_updates.is_set():
                latest_action = get_latest_action_description(conversation)
                activity_callback(latest_action)
                time.sleep(2)  # Update every 2 seconds
        
        # Start activity updater thread
        activity_thread = threading.Thread(target=update_activity, daemon=True)
        activity_thread.start()
        
        try:
            conversation.run()
        finally:
            # Stop activity updates
            stop_activity_updates.set()
            activity_thread.join(timeout=1)
    
    def _get_fix_summary(self, conversation, solver_dir: str, result: Dict[str, Any], activity_callback) -> Dict[str, Any]:
        """Try to get the fix summary from the agent."""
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
            summary_message = self.prompt_manager.get_solver_summary_request_prompt()
            conversation.send_message(summary_message)
            
            self._run_with_activity_updates(conversation, activity_callback)
            result["status"] = "completed_no_summary"
        
        return result
    
    def _finalize_pull_request(self, conversation, vulnerability: Dict[str, Any], activity_callback):
        """Ensure pull request is created."""
        if activity_callback:
            activity_callback("Finalizing pull request")
        pr_message = self.prompt_manager.get_solver_pr_finalize_prompt(vulnerability=vulnerability)
        conversation.send_message(pr_message)
        
        self._run_with_activity_updates(conversation, activity_callback)