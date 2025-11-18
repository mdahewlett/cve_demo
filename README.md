# CVE Scanning and Remediation System

An automated system for scanning repositories for CVEs (Common Vulnerabilities and Exposures) using Trivy and fixing them using OpenHands AI agents.

## Features

- **Automated CVE Scanning**: Uses Trivy to scan repositories for vulnerabilities
- **Parallel Remediation**: Deploys multiple AI agents in parallel to fix vulnerabilities
- **Automated Pull Requests**: Each agent creates a PR for their vulnerability fix
- **Docker Isolation**: Each agent runs in its own Docker workspace for safety
- **Configurable Concurrency**: Control the number of parallel agents
- **Real-time Status Updates**: Progress updates every 5 seconds with detailed agent activities showing actual actions (e.g., "Editing file package.json", "Running: npm install")
- **GitHub Integration**: Automatic branch creation, commits, and PR generation
- **Comprehensive Reporting**: Detailed JSON reports of scan results and fixes

## Enhanced Status Tracking

The system provides real-time visibility into agent activities with specific action descriptions:

### Agent Activity Types
- **File Operations**: 
  - "Viewing file package.json"
  - "Creating file security-patch.js" 
  - "Editing file requirements.txt"
- **Terminal Commands**: 
  - "Running: npm audit fix"
  - "Running: pip install --upgrade package==1.2.3"
- **Other Tools**: 
  - "Updating task tracker"
  - "Using browser"

This replaces generic "Analyzing vulnerability" messages with specific, actionable status updates that show exactly what each agent is doing in real-time.

## Architecture

The system consists of three main components:

1. **Scanner Agent**: Scans repositories using Trivy and outputs structured vulnerability data
2. **Solver Agents**: Individual agents that fix specific vulnerabilities in parallel
3. **Orchestrator**: Coordinates the scanning and remediation pipeline

## Installation

1. Clone this repository:
```bash
git clone <repository-url>
cd cve-demo
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Set up your LLM API key:
```bash
export LLM_API_KEY="your_anthropic_api_key_here"
```

## Usage

### Prerequisites

1. **Test the System**: Run the test script to verify everything is working
   ```bash
   python test_system.py
   ```

2. **OpenHands Agent Server** (Optional): For optimal performance, start an agent server
   ```bash
   # If available, start the agent server
   openhands-agent-server --port 8000
   ```
   
   **Note**: The system automatically falls back to LocalWorkspace if no agent server is available.

2. **Set Environment Variables**:
   ```bash
   export LLM_API_KEY="your_anthropic_api_key_here"
   export GITHUB_TOKEN="your_github_token_here"  # Optional, for private repos
   ```

### Basic Usage

Scan and fix vulnerabilities in a GitHub repository:
```bash
python cve_scan.py https://github.com/user/repo.git
```

Scan and fix vulnerabilities in a GitLab repository:
```bash
python cve_scan.py https://gitlab.com/user/repo.git
```

### Scan Only Mode

To only scan for vulnerabilities without attempting fixes:
```bash
python cve_scan.py https://github.com/user/repo.git --scan-only
```

### Custom Workspace Host

To use a different OpenHands agent server:
```bash
python cve_scan.py https://github.com/user/repo.git --workspace-host http://localhost:8001
```

### Configuration

The system can be configured using environment variables:

```bash
# LLM Configuration
export LLM_MODEL="anthropic/claude-sonnet-4-5-20250929"  # Default model
export LLM_API_KEY="your_api_key"                        # Required
export LLM_BASE_URL="https://api.anthropic.com"          # Optional

# Agent Configuration
export MAX_PARALLEL_AGENTS=3                             # Default: 3
export STATUS_UPDATE_INTERVAL=5                          # Default: 5 seconds

# GitHub Configuration (optional)
export GITHUB_TOKEN="your_github_token"                  # For private repositories

# Output Configuration
export VULNERABILITIES_FILE="vulnerabilities.json"       # Default filename
```

### Example with Custom Configuration

```bash
# Use 5 parallel agents with faster status updates
MAX_PARALLEL_AGENTS=5 STATUS_UPDATE_INTERVAL=3 python cve_scan.py https://github.com/user/repo.git
```

## Pull Request Workflow

Each solver agent automatically creates a pull request for their vulnerability fix:

1. **Branch Creation**: Agent creates a new branch named `fix-{cve-id}`
2. **Implementation**: Agent implements the vulnerability fix
3. **Commit**: Changes are committed with a descriptive message
4. **Push**: Branch is pushed to the remote repository
5. **PR Creation**: Pull request is opened with:
   - Title: `Fix {CVE-ID}: {Vulnerability Title}`
   - Description: Includes vulnerability details, changes made, and testing notes

### GitHub Token Requirements

For PR creation to work, you need:
- A GitHub token with repository write permissions
- Set the `GITHUB_TOKEN` environment variable
- The token must have access to the target repository

```bash
export GITHUB_TOKEN="ghp_your_github_token_here"
```

## Output Files

The system generates several output files:

- `vulnerabilities.json`: Structured vulnerability data from the scanner
- `remediation_results.json`: Detailed results of fix attempts
- Individual fix summaries in each agent's workspace

## Example Output

```
================================================================================
CVE SCANNING AND REMEDIATION SYSTEM
================================================================================
Repository: https://github.com/user/repo.git
Max parallel agents: 3
Status update interval: 5s
================================================================================

🔍 PHASE 1: CVE SCANNING
----------------------------------------
Starting vulnerability scan...
✅ Scan completed in 45.2s
📊 Found 8 vulnerabilities
📈 Vulnerability breakdown:
   CRITICAL: 2
   HIGH: 3
   MEDIUM: 2
   LOW: 1

🔧 PHASE 2: CVE REMEDIATION
----------------------------------------
Starting remediation of 8 vulnerabilities...
Using 3 parallel agents
CVE Remediation Progress: 3/8 completed
CVE Remediation Progress: 6/8 completed
Completed vulnerability CVE-2023-1234 (8/8)
✅ Remediation completed in 120.5s
📊 Results: 6 fixed, 2 failed
💾 Detailed results saved to remediation_results.json

================================================================================
PIPELINE SUMMARY
================================================================================
🔍 Scanning: ✅ Found 8 vulnerabilities in 45.2s
🔧 Remediation: ✅ 6/8 fixed in 120.5s (2 failed)

🎉 Overall Status: SUCCESS
================================================================================
```

## How It Works

### 1. CVE Scanning Phase

The scanner agent:
- Spins up a Docker workspace
- Installs Trivy vulnerability scanner
- Scans the target repository
- Extracts structured vulnerability data
- Saves results to `vulnerabilities.json`

### 2. CVE Remediation Phase

For each vulnerability:
- A solver agent is created with its own Docker workspace
- The repository is copied to the agent's workspace
- The agent analyzes the vulnerability and implements fixes
- Changes are copied back to the original repository
- Results are collected and aggregated

### 3. Parallel Execution

- Multiple solver agents run concurrently (configurable limit)
- Each agent gets its own isolated Docker environment
- Status updates are printed every 5 seconds
- Thread-safe progress tracking

## Supported Vulnerability Types

The system can handle various types of vulnerabilities:

- **Dependency vulnerabilities**: Updates package.json, requirements.txt, etc.
- **Configuration issues**: Fixes insecure configurations
- **Code vulnerabilities**: Patches vulnerable code patterns
- **Container vulnerabilities**: Updates base images and packages

## Limitations

- Requires Docker to be available and running
- Needs sufficient system resources for parallel agents
- Some vulnerabilities may require manual intervention
- Fix quality depends on the LLM's capabilities

## Troubleshooting

### Common Issues

1. **Docker not available**: Ensure Docker is installed and running
2. **API key not set**: Set the `LLM_API_KEY` environment variable
3. **Port conflicts**: Adjust `HOST_PORT_START` if ports are in use
4. **Resource constraints**: Reduce `MAX_PARALLEL_AGENTS` for limited systems

### Debug Mode

For more detailed logging, you can modify the agents to include debug output.

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Security Considerations

- Each agent runs in an isolated Docker container
- Repository changes are made in isolated workspaces first
- The system does not log individual agent actions for security
- API keys should be kept secure and not committed to version control
