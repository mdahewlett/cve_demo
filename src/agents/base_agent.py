"""Base agent class with common functionality."""

import os
import uuid
from typing import Dict, Any, Optional
from pydantic import SecretStr
from openhands.sdk import LLM, Agent, Conversation, RemoteWorkspace
from openhands.tools.preset.default import get_default_tools

from config.config import Config
from src.utils.prompt_manager import get_prompt_manager


class BaseAgent:
    """Base class for CVE agents with common functionality."""
    
    def __init__(self, config: Config, agent_id: str, workspace: RemoteWorkspace):
        self.config = config
        self.agent_id = agent_id
        self.workspace = workspace
        self.prompt_manager = get_prompt_manager()
        self.llm = LLM(
            usage_id=f"cve_agent_{agent_id}",
            model=config.llm_model,
            api_key=SecretStr(config.llm_api_key) if config.llm_api_key else None,
            base_url=config.llm_base_url,
        )
    
    def create_workspace_directory(self, prefix: str) -> str:
        """Create a unique workspace directory."""
        workspace_dir = f"/workspace/{prefix}_{self.agent_id}_{uuid.uuid4().hex[:8]}"
        self.workspace.execute_command(f"mkdir -p {workspace_dir}")
        return workspace_dir
    
    def clone_repository(self, repo_url: str, target_dir: str) -> bool:
        """Clone a repository to the target directory."""
        github_token = os.getenv('GITHUB_TOKEN')
        if github_token and 'github.com' in repo_url:
            # Use token for GitHub repositories
            if repo_url.startswith('https://github.com/'):
                auth_url = repo_url.replace('https://github.com/', f'https://{github_token}@github.com/')
            else:
                auth_url = repo_url
            clone_result = self.workspace.execute_command(f"cd {os.path.dirname(target_dir)} && git clone {auth_url} {os.path.basename(target_dir)}")
        else:
            # Clone without authentication for public repos
            clone_result = self.workspace.execute_command(f"cd {os.path.dirname(target_dir)} && git clone {repo_url} {os.path.basename(target_dir)}")
        
        return clone_result.exit_code == 0
    
    def create_agent_conversation(self) -> tuple[Agent, Conversation]:
        """Create an agent and conversation instance."""
        agent = Agent(
            llm=self.llm,
            tools=get_default_tools(enable_browser=False),
        )
        
        conversation = Conversation(
            agent=agent,
            workspace=self.workspace,
            visualizer=None,
        )
        
        return agent, conversation
    
    def setup_git_environment(self):
        """Set up git environment variables."""
        github_token = os.getenv('GITHUB_TOKEN')
        if github_token:
            self.workspace.execute_command(f"export GITHUB_TOKEN={github_token}")
    
    def cleanup_directory(self, directory: str):
        """Clean up a workspace directory."""
        try:
            self.workspace.execute_command(f"rm -rf {directory}")
        except Exception:
            pass