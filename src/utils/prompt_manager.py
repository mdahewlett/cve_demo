"""Prompt template management utilities."""

import os
from pathlib import Path
from typing import Dict, Any
from jinja2 import Environment, FileSystemLoader, Template


class PromptManager:
    """Manages prompt templates for CVE scanning and remediation."""
    
    def __init__(self, templates_dir: str = None):
        """
        Initialize the prompt manager.
        
        Args:
            templates_dir: Path to templates directory. If None, uses default location.
        """
        if templates_dir is None:
            # Default to templates/prompts relative to project root
            project_root = Path(__file__).parent.parent.parent
            templates_dir = project_root / "templates" / "prompts"
        
        self.templates_dir = Path(templates_dir)
        self.env = Environment(
            loader=FileSystemLoader(str(self.templates_dir)),
            trim_blocks=True,
            lstrip_blocks=True
        )
    
    def load_template(self, template_name: str) -> Template:
        """
        Load a template by name.
        
        Args:
            template_name: Name of the template file (without .txt extension)
            
        Returns:
            Jinja2 Template object
        """
        template_file = f"{template_name}.txt"
        return self.env.get_template(template_file)
    
    def render_template(self, template_name: str, **kwargs) -> str:
        """
        Render a template with the given variables.
        
        Args:
            template_name: Name of the template file (without .txt extension)
            **kwargs: Variables to pass to the template
            
        Returns:
            Rendered template string
        """
        template = self.load_template(template_name)
        return template.render(**kwargs)
    
    def get_scanner_main_prompt(self, repo_dir: str, scanner_dir: str, vulnerabilities_file: str) -> str:
        """Get the main scanner prompt."""
        return self.render_template(
            "scanner_main",
            repo_dir=repo_dir,
            scanner_dir=scanner_dir,
            vulnerabilities_file=vulnerabilities_file
        )
    
    def get_scanner_fallback_prompt(self, scanner_dir: str, vulnerabilities_file: str) -> str:
        """Get the scanner fallback prompt."""
        return self.render_template(
            "scanner_fallback",
            scanner_dir=scanner_dir,
            vulnerabilities_file=vulnerabilities_file
        )
    
    def get_solver_main_prompt(self, vulnerability: Dict[str, Any], repo_dir: str, solver_dir: str) -> str:
        """Get the main solver prompt."""
        return self.render_template(
            "solver_main",
            vulnerability=vulnerability,
            repo_dir=repo_dir,
            solver_dir=solver_dir
        )
    
    def get_solver_summary_request_prompt(self) -> str:
        """Get the solver summary request prompt."""
        return self.render_template("solver_summary_request")
    
    def get_solver_pr_finalize_prompt(self, vulnerability: Dict[str, Any]) -> str:
        """Get the solver PR finalization prompt."""
        return self.render_template(
            "solver_pr_finalize",
            vulnerability=vulnerability
        )


# Global instance for easy access
_prompt_manager = None


def get_prompt_manager() -> PromptManager:
    """Get the global prompt manager instance."""
    global _prompt_manager
    if _prompt_manager is None:
        _prompt_manager = PromptManager()
    return _prompt_manager