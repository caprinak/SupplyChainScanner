import os
import json
import argparse
import platform
import subprocess
from pathlib import Path

# Known malicious packages list from GIS alert
MALICIOUS_NPM = {
    "async-pipeline-builder", "build-scripts-utils", "chain-key-validator", 
    "crypto-credential-scanner", "defi-env-auditor", "defi-threat-scanner", 
    "deployment-key-auditor", "dev-env-bootstrapper", "eth-wallet-sentinel", 
    "llm-context-compressor", "mnemonic-safety-check", "model-switch-router", 
    "node-setup-helpers", "project-init-tools", "prompt-engineering-toolkit", 
    "solidity-deploy-guard", "token-usage-tracker", "wallet-backup-verifier", 
    "wallet-security-checker", "web3-secrets-detector", "workspace-config-loader"
}

MALICIOUS_PYPI = {
    "cryptowallet-safety", "data-pipeline-check", "defi-risk-scanner", 
    "env-loader-cli", "eth-security-auditor", "git-config-sync", 
    "solidity-build-guard"
}

MALICIOUS_CRATES = {
    "move-analyzer-build", "move-compiler-tools", "move-project-builder", 
    "sui-framework-helpers", "sui-move-build-helper", "sui-sdk-build-utils"
}

def scan_npm(file_path):
    issues = []
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            deps = data.get('dependencies', {})
            dev_deps = data.get('devDependencies', {})
            
            for dep in deps:
                if dep in MALICIOUS_NPM:
                    issues.append(f"Found malicious NPM package in dependencies: {dep}")
            for dep in dev_deps:
                if dep in MALICIOUS_NPM:
                    issues.append(f"Found malicious NPM package in devDependencies: {dep}")
    except Exception as e:
        issues.append(f"Error parsing {file_path}: {e}")
    return issues

def scan_pypi(file_path):
    issues = []
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
            for pkg in MALICIOUS_PYPI:
                # Basic text match. Works for requirements.txt, Pipfile, pyproject.toml
                if pkg in content:
                    issues.append(f"Found potentially malicious PyPI package: {pkg}")
    except Exception as e:
        issues.append(f"Error parsing {file_path}: {e}")
    return issues

def scan_crates(file_path):
    issues = []
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()
            for pkg in MALICIOUS_CRATES:
                if pkg in content:
                    issues.append(f"Found potentially malicious Crate: {pkg}")
    except Exception as e:
        issues.append(f"Error parsing {file_path}: {e}")
    return issues

def check_files(target_dir):
    print(f"\n[*] Scanning files in: {target_dir}")
    found_issues = False
    for root, dirs, files in os.walk(target_dir):
        # Avoid checking inside node_modules or .git entirely to speed up parsing
        if 'node_modules' in dirs:
            dirs.remove('node_modules')
        if '.git' in dirs:
            dirs.remove('.git')
        if '.venv' in dirs:
            dirs.remove('.venv')

        for file in files:
            path = os.path.join(root, file)
            issues = []
            if file == 'package.json':
                issues = scan_npm(path)
            elif file in ('requirements.txt', 'pyproject.toml', 'Pipfile'):
                issues = scan_pypi(path)
            elif file == 'Cargo.toml':
                issues = scan_crates(path)
            
            if issues:
                found_issues = True
                print(f"[!] Issues in {path}:")
                for issue in issues:
                    print(f"    - {issue}")
    if not found_issues:
        print("[+] No malicious packages found.")

def scan_persistence():
    print("\n[*] Scanning for persistence mechanisms...")
    os_name = platform.system()
    
    # 1. Shell Hooks (Cross-platform checks)
    home_dir = str(Path.home())
    shell_files = ['.bashrc', '.zshrc', '.profile', '.bash_profile']
    for sf in shell_files:
        sf_path = os.path.join(home_dir, sf)
        if os.path.exists(sf_path):
            # Just report size/modification, could do deeper inspection
            stats = os.stat(sf_path)
            if stats.st_size > 10000: # unusually large profile
                print(f"[!] Warning: Large shell profile file found: {sf_path} ({stats.st_size} bytes)")
    
    # PowerShell profile on Windows
    if os_name == "Windows":
        ps_profile = os.path.join(home_dir, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1")
        if os.path.exists(ps_profile):
            print(f"[i] PowerShell profile found at {ps_profile}. Please review manually.")

    # 2. Scheduled Tasks / Cron
    if os_name == "Windows":
        print("[*] Checking Windows Scheduled Tasks (Summary)...")
        try:
            # We just test running it to show it's active. Parsing everything is complex.
            output = subprocess.check_output(["schtasks", "/query", "/fo", "csv"], stderr=subprocess.DEVNULL, universal_newlines=True)
            task_count = len(output.strip().split('\n')) - 1
            print(f"[i] Found {task_count} Scheduled Tasks. Manual review of unusual tasks recommended.")
        except Exception as e:
            print(f"[-] Could not query Scheduled Tasks: {e}")
            
        print("[*] Checking Startup Folder...")
        startup_paths = [
            os.path.join(os.environ.get('APPDATA', ''), r'Microsoft\Windows\Start Menu\Programs\Startup'),
            os.path.join(os.environ.get('PROGRAMDATA', ''), r'Microsoft\Windows\Start Menu\Programs\Startup')
        ]
        for sp in startup_paths:
            if os.path.exists(sp):
                files = os.listdir(sp)
                if files:
                    print(f"[!] Files found in startup folder ({sp}): {files}")

    elif os_name in ("Linux", "Darwin"):
        print("[*] Checking Cron Jobs...")
        try:
            output = subprocess.check_output(["crontab", "-l"], stderr=subprocess.DEVNULL, universal_newlines=True)
            if output.strip():
                print(f"[!] User crontab exists:\n{output}")
        except subprocess.CalledProcessError:
            pass # No crontab for user

def main():
    parser = argparse.ArgumentParser(description="Supply Chain Malicious Package & Persistence Scanner")
    parser.add_argument(
        "target_dir", 
        nargs="?", 
        default=r"D:\World of Wizard\AI SPONSOR",
        help=r"Directory to scan (default: D:\World of Wizard\AI SPONSOR)"
    )
    args = parser.parse_args()

    target_dir = args.target_dir
    if not os.path.exists(target_dir):
        print(f"[-] Target directory does not exist: {target_dir}")
        return

    print("=" * 60)
    print(" Supply Chain & Persistence Security Scanner")
    print("=" * 60)
    
    check_files(target_dir)
    scan_persistence()
    
    print("\n[*] Scan complete. Please review any warnings.")

if __name__ == "__main__":
    main()
