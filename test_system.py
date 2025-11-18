#!/usr/bin/env python3
"""
Simple test script to verify the CVE scanning and remediation system works.
"""

import os
import sys
from pathlib import Path

# Add the project root to the Python path
sys.path.insert(0, str(Path(__file__).parent))

from config.config import Config
from src.cve_orchestrator import CVEOrchestrator


def test_system_initialization():
    """Test that the system can initialize properly."""
    print("🧪 Testing system initialization...")
    
    # Set minimal required environment
    os.environ['LLM_API_KEY'] = 'test_key_for_initialization'
    
    try:
        config = Config.from_env()
        orchestrator = CVEOrchestrator(config)
        print("✅ System initialization successful!")
        return True
    except Exception as e:
        print(f"❌ System initialization failed: {e}")
        return False


def test_scanner_import():
    """Test that scanner components can be imported."""
    print("🧪 Testing scanner imports...")
    
    try:
        from src.scanner_agent import CVEScanner
        print("✅ Scanner import successful!")
        return True
    except Exception as e:
        print(f"❌ Scanner import failed: {e}")
        return False


def test_solver_import():
    """Test that solver components can be imported."""
    print("🧪 Testing solver imports...")
    
    try:
        from src.solver_agent import CVESolver, ParallelCVESolver
        print("✅ Solver import successful!")
        return True
    except Exception as e:
        print(f"❌ Solver import failed: {e}")
        return False


def test_config_loading():
    """Test configuration loading."""
    print("🧪 Testing configuration loading...")
    
    try:
        # Set test environment variables
        os.environ['LLM_API_KEY'] = 'test_key'
        os.environ['MAX_PARALLEL_AGENTS'] = '2'
        os.environ['STATUS_UPDATE_INTERVAL'] = '3'
        
        config = Config.from_env()
        
        assert config.llm_api_key == 'test_key'
        assert config.max_parallel_agents == 2
        assert config.status_update_interval == 3
        
        print("✅ Configuration loading successful!")
        return True
    except Exception as e:
        print(f"❌ Configuration loading failed: {e}")
        return False


def main():
    """Run all tests."""
    print("🚀 Starting CVE System Tests\n")
    
    tests = [
        test_config_loading,
        test_scanner_import,
        test_solver_import,
        test_system_initialization,
    ]
    
    passed = 0
    total = len(tests)
    
    for test in tests:
        if test():
            passed += 1
        print()  # Add spacing between tests
    
    print(f"📊 Test Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! The system is ready to use.")
        print("\n📖 Next steps:")
        print("1. Set your LLM_API_KEY environment variable")
        print("2. Optionally set GITHUB_TOKEN for private repositories")
        print("3. Run: python cve_scan.py <git-repo-url>")
        return True
    else:
        print("❌ Some tests failed. Please check the errors above.")
        return False


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)