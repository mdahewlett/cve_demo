#!/usr/bin/env python3
"""Test script to verify the refactored code works correctly."""

import sys
from pathlib import Path

# Add the project root to the Python path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

def test_imports():
    """Test that all imports work correctly."""
    print("Testing imports...")
    
    try:
        from config.config import Config
        print("✅ Config import successful")
    except ImportError as e:
        print(f"❌ Config import failed: {e}")
        return False
    
    try:
        from src.utils.prompt_manager import get_prompt_manager
        print("✅ Prompt manager import successful")
    except ImportError as e:
        print(f"❌ Prompt manager import failed: {e}")
        return False
    
    try:
        from src.utils.activity_tracker import get_latest_action_description
        print("✅ Activity tracker import successful")
    except ImportError as e:
        if "openhands" in str(e):
            print("⚠️  Activity tracker import skipped (OpenHands SDK not available)")
        else:
            print(f"❌ Activity tracker import failed: {e}")
            return False
    
    # Test OpenHands-dependent imports (may not be available in test environment)
    openhands_dependent = [
        ("src.agents.base_agent", "BaseAgent"),
        ("src.agents.cve_scanner", "CVEScanner"),
        ("src.agents.cve_solver", "CVESolver"),
        ("src.agents.parallel_solver", "ParallelCVESolver"),
        ("src.cve_orchestrator", "CVEOrchestrator"),
    ]
    
    for module_name, class_name in openhands_dependent:
        try:
            module = __import__(module_name, fromlist=[class_name])
            getattr(module, class_name)
            print(f"✅ {class_name} import successful")
        except ImportError as e:
            if "openhands" in str(e):
                print(f"⚠️  {class_name} import skipped (OpenHands SDK not available)")
            else:
                print(f"❌ {class_name} import failed: {e}")
                return False
    
    return True

def test_prompt_manager():
    """Test that the prompt manager works correctly."""
    print("\nTesting prompt manager...")
    
    try:
        from src.utils.prompt_manager import get_prompt_manager
        
        pm = get_prompt_manager()
        
        # Test scanner prompts
        scanner_prompt = pm.get_scanner_main_prompt(
            repo_dir="/test/repo",
            scanner_dir="/test/scanner",
            vulnerabilities_file="test.json"
        )
        assert "/test/repo" in scanner_prompt
        assert "/test/scanner" in scanner_prompt
        assert "test.json" in scanner_prompt
        print("✅ Scanner prompt generation successful")
        
        # Test solver prompts
        test_vuln = {
            "id": "CVE-2023-TEST",
            "severity": "HIGH",
            "title": "Test vulnerability",
            "description": "Test description",
            "affected_files": ["test.py"],
            "fix_recommendation": "Update package"
        }
        
        solver_prompt = pm.get_solver_main_prompt(
            vulnerability=test_vuln,
            repo_dir="/test/repo",
            solver_dir="/test/solver"
        )
        assert "CVE-2023-TEST" in solver_prompt
        assert "HIGH" in solver_prompt
        assert "Test vulnerability" in solver_prompt
        print("✅ Solver prompt generation successful")
        
        return True
        
    except Exception as e:
        print(f"❌ Prompt manager test failed: {e}")
        return False

def test_config():
    """Test that configuration loading works."""
    print("\nTesting configuration...")
    
    try:
        from config.config import Config
        
        # Test default config
        config = Config()
        assert config.llm_model == "anthropic/claude-sonnet-4-5-20250929"
        assert config.max_parallel_agents == 3
        assert config.vulnerabilities_file == "vulnerabilities.json"
        print("✅ Default configuration successful")
        
        return True
        
    except Exception as e:
        print(f"❌ Configuration test failed: {e}")
        return False

def main():
    """Run all tests."""
    print("=" * 60)
    print("REFACTORING VERIFICATION TESTS")
    print("=" * 60)
    
    tests = [
        test_imports,
        test_prompt_manager,
        test_config,
    ]
    
    passed = 0
    total = len(tests)
    
    for test in tests:
        if test():
            passed += 1
        print()
    
    print("=" * 60)
    print(f"RESULTS: {passed}/{total} tests passed")
    
    if passed == total:
        print("🎉 All tests passed! Refactoring successful.")
        return 0
    else:
        print("❌ Some tests failed. Please check the issues above.")
        return 1

if __name__ == "__main__":
    sys.exit(main())