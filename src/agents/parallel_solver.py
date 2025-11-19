"""Parallel CVE solver manager."""

import concurrent.futures
import threading
import time
from typing import List, Dict, Any

from openhands.sdk import RemoteWorkspace

from config.config import Config
from src.agents.cve_solver import CVESolver


class ParallelCVESolver:
    """Manages multiple CVE solver agents running in parallel."""
    
    def __init__(self, config: Config, workspace: RemoteWorkspace):
        self.config = config
        self.workspace = workspace
        
    def solve_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]], repo_url: str) -> List[Dict[str, Any]]:
        """
        Solve multiple vulnerabilities in parallel.
        
        Args:
            vulnerabilities: List of vulnerability dictionaries
            repo_url: Git URL of the repository
            
        Returns:
            List of fix results
        """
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