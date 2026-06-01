# Supply Chain and Persistence Scanner

This tool is designed to scan projects for a specific list of known malicious supply chain packages across npm, PyPI, and Crates.io, as identified in recent security alerts. It also performs basic checks for common persistence mechanisms like Scheduled Tasks, Startup folders, and modified shell profiles.

## Prerequisites

- **Python 3.x**
- No external dependencies are required. The script uses only built-in standard Python libraries.

## How to Run

You can run the scanner from your command prompt or PowerShell.

### 1. Scan the Default Directory

If you run the script without any arguments, it will automatically default to scanning the parent directory (`D:\World of Wizard\AI SPONSOR`).

```bash
python scanner.py
```

### 2. Scan a Specific Directory

To scan any other directory on your system, simply provide the path to that directory as an argument:

```bash
# Example: Scanning a specific project folder
python scanner.py "C:\Path\To\Your\Project"

# Example: Scanning another drive
python scanner.py "E:\Projects"
```

## What it Checks

### 1. Malicious Packages
It scans the following files to detect known threats:
- **npm**: `package.json` (Checks both `dependencies` and `devDependencies`)
- **PyPI**: `requirements.txt`, `Pipfile`, `pyproject.toml`
- **Crates.io**: `Cargo.toml`

### 2. Persistence Mechanisms
It also conducts checks across your system to detect potential persistence methods left by attackers:
- **Windows**:
  - Counts the number of active Scheduled Tasks (investigate if unusually high)
  - Scans user and system Startup folders for suspicious executables or shortcuts
  - Checks the PowerShell profile (`$PROFILE`)
- **Linux/macOS/WSL**:
  - Checks the user's `crontab`
- **Cross-Platform**:
  - Checks shell profiles (`.bashrc`, `.zshrc`, `.profile`) for unusually large file sizes, which is a common indicator of injected payloads.
