# Test Repository

This is a test repository with intentionally vulnerable dependencies for testing the CVE scanning and remediation system.

## Vulnerable Dependencies

### Node.js (package.json)
- lodash 4.17.15 (has known vulnerabilities)
- express 4.16.0 (outdated version)
- axios 0.18.0 (has vulnerabilities)
- moment 2.24.0 (deprecated package)
- webpack 4.28.0 (outdated dev dependency)

### Python (requirements.txt)
- Django 2.1.0 (has security vulnerabilities)
- requests 2.18.0 (outdated version)
- Pillow 5.2.0 (has vulnerabilities)
- PyYAML 3.13 (unsafe loading vulnerabilities)

This repository is used for testing the automated CVE remediation system.