"""Main orchestrator for CVE scanning and remediation system."""

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import List, Dict, Any

# Add the project root to the Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

# Configure silent logging before importing OpenHands components
from src.utils.logging_config import configure_silent_logging
configure_silent_logging()

from openhands.sdk import RemoteWorkspace, LocalWorkspace
from config.config import Config
from src.agents.cve_scanner import CVEScanner
from src.agents.parallel_solver import ParallelCVESolver
import tempfile
import requests


class CVEOrchestrator:
    """Main orchestrator for the CVE scanning and remediation system."""
    
    def __init__(self, config: Config, workspace_host: str = "http://localhost:8000"):
        self.config = config
        
        # Try to use RemoteWorkspace, fallback to LocalWorkspace
        try:
            # Check if agent server is available
            response = requests.get(f"{workspace_host}/health", timeout=5)
            if response.status_code == 200:
                self.workspace = RemoteWorkspace(host=workspace_host, working_dir="/workspace")
                print(f"✅ Connected to OpenHands agent server at {workspace_host}")
            else:
                raise Exception("Agent server not healthy")
        except Exception as e:
            print(f"⚠️  Could not connect to agent server at {workspace_host}: {e}")
            print("🔄 Falling back to LocalWorkspace")
            temp_dir = tempfile.mkdtemp(prefix="cve_workspace_")
            self.workspace = LocalWorkspace(working_dir=temp_dir)
            print(f"✅ Using LocalWorkspace at {temp_dir}")
        
        self.scanner = CVEScanner(config, self.workspace)
        self.solver = ParallelCVESolver(config, self.workspace)
        
    def run_full_pipeline(self, repo_url: str, scan_only: bool = False) -> Dict[str, Any]:
        """
        Run the complete CVE scanning and remediation pipeline.
        
        Args:
            repo_url: Git URL of the repository to scan and fix
            scan_only: If True, only perform scanning without remediation
            
        Returns:
            Dictionary with pipeline results
        """
        print("=" * 80)
        print("CVE SCANNING AND REMEDIATION SYSTEM")
        print("=" * 80)
        print(f"Repository: {repo_url}")
        print(f"Max parallel agents: {self.config.max_parallel_agents}")
        print(f"Status update interval: {self.config.status_update_interval}s")
        print("=" * 80)
        
        results = {
            "repo_url": repo_url,
            "scan_results": {},
            "remediation_results": {},
            "summary": {}
        }
        
        # Phase 1: CVE Scanning
        print("\n🔍 PHASE 1: CVE SCANNING")
        print("-" * 40)
        
        start_time = time.time()
        try:
            print("Starting vulnerability scan...")
            vulnerabilities = self.scanner.scan_repository(repo_url)
            
            # Save vulnerabilities to file
            vuln_file_path = self.config.vulnerabilities_file
            self.scanner.save_vulnerabilities(vulnerabilities, vuln_file_path)
            
            scan_duration = time.time() - start_time
            results["scan_results"] = {
                "success": True,
                "vulnerabilities_found": len(vulnerabilities),
                "vulnerabilities_file": vuln_file_path,
                "duration_seconds": scan_duration,
                "vulnerabilities": vulnerabilities
            }
            
            print(f"✅ Scan completed in {scan_duration:.1f}s")
            print(f"📊 Found {len(vulnerabilities)} vulnerabilities")
            
            # Print vulnerability summary
            if vulnerabilities:
                severity_counts = {}
                for vuln in vulnerabilities:
                    severity = vuln.get("severity", "UNKNOWN")
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1
                
                print("📈 Vulnerability breakdown:")
                for severity, count in sorted(severity_counts.items()):
                    print(f"   {severity}: {count}")
            
        except Exception as e:
            scan_duration = time.time() - start_time
            results["scan_results"] = {
                "success": False,
                "error": str(e),
                "duration_seconds": scan_duration,
                "vulnerabilities": []
            }
            results["summary"] = {
                "overall_success": False,
                "scan_success": False,
                "remediation_success": False,
                "total_vulnerabilities": 0,
                "successful_fixes": 0,
                "failed_fixes": 0
            }
            print(f"❌ Scan failed after {scan_duration:.1f}s: {e}")
            return results
        
        # Phase 2: CVE Remediation (if not scan-only)
        if not scan_only and vulnerabilities:
            print(f"\n🔧 PHASE 2: CVE REMEDIATION")
            print("-" * 40)
            
            start_time = time.time()
            try:
                print(f"Starting remediation of {len(vulnerabilities)} vulnerabilities...")
                print(f"Using {self.config.max_parallel_agents} parallel agents")
                
                fix_results = self.solver.solve_vulnerabilities(vulnerabilities, repo_url)
                
                remediation_duration = time.time() - start_time
                
                # Analyze results
                successful_fixes = [r for r in fix_results if r["status"] in ["completed", "completed_no_summary"]]
                failed_fixes = [r for r in fix_results if r["status"] == "failed"]
                
                results["remediation_results"] = {
                    "success": True,
                    "total_vulnerabilities": len(vulnerabilities),
                    "successful_fixes": len(successful_fixes),
                    "failed_fixes": len(failed_fixes),
                    "duration_seconds": remediation_duration,
                    "fix_details": fix_results
                }
                
                print(f"✅ Remediation completed in {remediation_duration:.1f}s")
                print(f"📊 Results: {len(successful_fixes)} fixed, {len(failed_fixes)} failed")
                
                # Save remediation results
                results_file = os.path.join(repo_path, "remediation_results.json")
                with open(results_file, 'w') as f:
                    json.dump(fix_results, f, indent=2)
                print(f"💾 Detailed results saved to {results_file}")
                
            except Exception as e:
                remediation_duration = time.time() - start_time
                results["remediation_results"] = {
                    "success": False,
                    "error": str(e),
                    "duration_seconds": remediation_duration
                }
                print(f"❌ Remediation failed after {remediation_duration:.1f}s: {e}")
        
        elif scan_only:
            print("\n⏭️  Skipping remediation (scan-only mode)")
            results["remediation_results"] = {"skipped": True, "reason": "scan_only_mode"}
        
        elif not vulnerabilities:
            print("\n🎉 No vulnerabilities found - no remediation needed!")
            results["remediation_results"] = {"skipped": True, "reason": "no_vulnerabilities"}
        
        # Generate summary
        self._generate_summary(results)
        
        return results
    
    def _generate_summary(self, results: Dict[str, Any]):
        """Generate and print a summary of the pipeline results."""
        print("\n" + "=" * 80)
        print("PIPELINE SUMMARY")
        print("=" * 80)
        
        scan_results = results.get("scan_results", {})
        remediation_results = results.get("remediation_results", {})
        
        # Scan summary
        if scan_results.get("success"):
            vuln_count = scan_results.get("vulnerabilities_found", 0)
            scan_time = scan_results.get("duration_seconds", 0)
            print(f"🔍 Scanning: ✅ Found {vuln_count} vulnerabilities in {scan_time:.1f}s")
        else:
            print(f"🔍 Scanning: ❌ Failed - {scan_results.get('error', 'Unknown error')}")
        
        # Remediation summary
        if remediation_results.get("skipped"):
            reason = remediation_results.get("reason", "unknown")
            print(f"🔧 Remediation: ⏭️  Skipped ({reason})")
        elif remediation_results.get("success"):
            total = remediation_results.get("total_vulnerabilities", 0)
            fixed = remediation_results.get("successful_fixes", 0)
            failed = remediation_results.get("failed_fixes", 0)
            duration = remediation_results.get("duration_seconds", 0)
            print(f"🔧 Remediation: ✅ {fixed}/{total} fixed in {duration:.1f}s ({failed} failed)")
        elif "error" in remediation_results:
            print(f"🔧 Remediation: ❌ Failed - {remediation_results.get('error', 'Unknown error')}")
        
        # Overall status
        overall_success = (
            scan_results.get("success", False) and 
            (remediation_results.get("success", False) or remediation_results.get("skipped", False))
        )
        
        status_emoji = "🎉" if overall_success else "⚠️"
        print(f"\n{status_emoji} Overall Status: {'SUCCESS' if overall_success else 'PARTIAL/FAILED'}")
        print("=" * 80)
        
        results["summary"] = {
            "overall_success": overall_success,
            "scan_success": scan_results.get("success", False),
            "remediation_success": remediation_results.get("success", False) or remediation_results.get("skipped", False)
        }


def main():
    """Main entry point for the CVE orchestrator."""
    parser = argparse.ArgumentParser(
        description="CVE Scanning and Remediation System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Scan and fix vulnerabilities in a GitHub repository
  python cve_scan.py https://github.com/user/repo.git
  
  # Scan only (no remediation)
  python cve_scan.py https://github.com/user/repo.git --scan-only
  
  # Use custom configuration
  MAX_PARALLEL_AGENTS=5 python cve_scan.py https://github.com/user/repo.git
  
Environment Variables:
  LLM_API_KEY: Required - Your LLM API key (e.g., Anthropic API key)
  GITHUB_TOKEN: Optional - GitHub token for private repositories
  MAX_PARALLEL_AGENTS: Optional - Number of parallel solver agents (default: 3)
        """
    )
    
    parser.add_argument(
        "repo_url",
        help="Git URL of the repository to scan and fix (e.g., https://github.com/user/repo.git)"
    )
    
    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Only perform scanning, skip remediation"
    )
    
    parser.add_argument(
        "--workspace-host",
        default="http://localhost:8000",
        help="OpenHands agent server URL (default: http://localhost:8000)"
    )
    
    args = parser.parse_args()
    
    # Validate repository URL
    if not (args.repo_url.startswith('http://') or args.repo_url.startswith('https://') or args.repo_url.startswith('git@')):
        print(f"❌ Error: Repository URL '{args.repo_url}' must be a valid Git URL")
        print("Examples: https://github.com/user/repo.git or git@github.com:user/repo.git")
        sys.exit(1)
    
    # Load configuration
    try:
        config = Config.from_env()
        
        # Validate required configuration
        if not config.llm_api_key:
            print("❌ Error: LLM_API_KEY environment variable is required")
            print("Please set your API key: export LLM_API_KEY=your_api_key_here")
            sys.exit(1)
            
    except Exception as e:
        print(f"❌ Error loading configuration: {e}")
        sys.exit(1)
    
    # Run the orchestrator
    try:
        orchestrator = CVEOrchestrator(config, workspace_host=args.workspace_host)
        results = orchestrator.run_full_pipeline(
            repo_url=args.repo_url,
            scan_only=args.scan_only
        )
        
        # Exit with appropriate code
        if results["summary"]["overall_success"]:
            sys.exit(0)
        else:
            sys.exit(1)
            
    except KeyboardInterrupt:
        print("\n\n⚠️  Pipeline interrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()