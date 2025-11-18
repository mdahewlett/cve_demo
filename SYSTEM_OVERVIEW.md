# CVE Scanning and Remediation System - Architecture Overview

## System Architecture

This system implements a distributed CVE scanning and remediation pipeline using the OpenHands Software Agent SDK. The architecture has been designed to work with Git repositories and uses a shared RemoteWorkspace approach for scalability and efficiency.

## Key Components

### 1. Scanner Agent (`src/scanner_agent.py`)
- **Purpose**: Scans Git repositories for CVEs using Trivy security scanner
- **Workspace**: Uses unique directories (`/workspace/scanner_*`) in shared RemoteWorkspace
- **Input**: Git repository URLs (supports GitHub, GitLab, etc.)
- **Output**: Structured vulnerability data in JSON format
- **Features**:
  - Clones repositories using Git (supports GITHUB_TOKEN for private repos)
  - Runs Trivy scan in Docker container for security isolation
  - Parses and structures vulnerability data
  - Automatic cleanup of temporary directories

### 2. Solver Agents (`src/solver_agent.py`)
- **Purpose**: Attempts to fix individual vulnerabilities using AI agents
- **Workspace**: Each solver gets unique directory (`/workspace/solver_*`) in shared RemoteWorkspace
- **Parallelization**: Configurable number of parallel agents (default: 3)
- **Features**:
  - Clones fresh copy of repository for each vulnerability
  - Uses OpenHands Agent with LLM to analyze and fix vulnerabilities
  - Generates fix summaries and tracks changes made
  - Automatic cleanup after processing

### 3. Orchestrator (`src/cve_orchestrator.py`)
- **Purpose**: Coordinates the entire scanning and remediation pipeline
- **Features**:
  - Two-phase execution: scanning followed by parallel remediation
  - Status updates every 5 seconds during remediation
  - Comprehensive result tracking and reporting
  - Error handling and graceful degradation

### 4. Configuration System (`config/config.py`)
- **Environment Variables**:
  - `LLM_API_KEY`: Required - API key for LLM (e.g., Anthropic)
  - `GITHUB_TOKEN`: Optional - For accessing private repositories
  - `MAX_PARALLEL_AGENTS`: Optional - Number of parallel solver agents (default: 3)
  - `STATUS_UPDATE_INTERVAL`: Optional - Status update frequency (default: 5s)
  - `LLM_MODEL`: Optional - LLM model to use
  - `LLM_BASE_URL`: Optional - Custom LLM endpoint

## Workspace Strategy

### Shared RemoteWorkspace Approach
- **Single Agent Server**: All agents connect to one OpenHands agent server (localhost:8000)
- **Directory Isolation**: Each agent works in unique directories to prevent conflicts
- **Resource Efficiency**: Shared workspace reduces resource overhead compared to individual Docker containers
- **Scalability**: Easy to scale by adjusting MAX_PARALLEL_AGENTS

### Directory Structure
```
/workspace/
├── scanner_<uuid>/          # Scanner agent workspace
│   └── repo/               # Cloned repository for scanning
├── solver_<agent_id>_<uuid>/ # Solver agent workspaces
│   └── repo/               # Cloned repository for fixing
└── vulnerabilities.json    # Shared vulnerability data
```

## Data Flow

1. **Input**: Git repository URL provided by user
2. **Scanning Phase**:
   - Scanner agent clones repository to unique directory
   - Trivy scan executed in Docker container
   - Vulnerabilities parsed and saved to JSON
3. **Remediation Phase**:
   - Multiple solver agents start in parallel
   - Each agent clones fresh copy of repository
   - AI agents analyze and attempt to fix assigned vulnerabilities
   - Results collected and aggregated
4. **Output**: Comprehensive report with scan results and fix attempts

## Security Considerations

- **Isolation**: Each agent works in isolated directories
- **Docker Security**: Trivy runs in containerized environment
- **Token Management**: GITHUB_TOKEN handled securely for private repos
- **Cleanup**: Automatic cleanup of temporary directories and sensitive data

## Usage Examples

### Basic Usage
```bash
# Start OpenHands agent server
openhands-agent-server --port 8000

# Set environment variables
export LLM_API_KEY="your_anthropic_api_key"
export GITHUB_TOKEN="your_github_token"  # Optional

# Scan and fix vulnerabilities
python cve_scan.py https://github.com/user/repo.git
```

### Advanced Configuration
```bash
# Use 5 parallel agents with faster updates
MAX_PARALLEL_AGENTS=5 STATUS_UPDATE_INTERVAL=3 python cve_scan.py https://github.com/user/repo.git

# Scan only (no remediation)
python cve_scan.py https://github.com/user/repo.git --scan-only

# Custom workspace host
python cve_scan.py https://github.com/user/repo.git --workspace-host http://localhost:8001
```

## Output Files

- `vulnerabilities.json`: Structured vulnerability data from scanner
- Console output: Real-time progress updates and summary statistics
- Agent workspaces: Individual fix summaries and modified files

## Error Handling

- **Network Issues**: Graceful handling of Git clone failures
- **Scan Failures**: Continue with available vulnerability data
- **Fix Failures**: Individual agent failures don't stop other agents
- **Resource Limits**: Configurable parallelism to manage resource usage

## Future Enhancements

- Support for additional vulnerability scanners
- Integration with CI/CD pipelines
- Webhook support for automated scanning
- Enhanced reporting and metrics
- Support for multiple Git hosting platforms