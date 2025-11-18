#!/usr/bin/env python3
"""
Convenient entry point for the CVE scanning and remediation system.
"""

import sys
from pathlib import Path

# Add the project root to the Python path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from src.cve_orchestrator import main

if __name__ == "__main__":
    main()