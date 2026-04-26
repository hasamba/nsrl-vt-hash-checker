# NSRL & VirusTotal Hash Checker

This tool allows you to scan a Windows system for PE files (.exe, .dll, .sys), calculate their SHA-1 hashes, verify them against the National Software Reference Library (NSRL) database, and check unknown hashes against VirusTotal.

## Prerequisites

1. **Python 3.8+**: Ensure Python is installed and added to your PATH.
2. **Dependencies**: Install the required Python packages.
   ```bash
   pip install requests
   ```
3. **PowerShell**: Required for fast file hashing (built-in on Windows).
4. **NSRL Database**:
   - Download the "NSRL RDS" (Reference Data Set) from the [NSRL Website](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download/current-rds).
   - Use the Modern RDS (minimal) SQLite format (RDS_*.db files).

5. **VirusTotal API Key** (Optional):
   - Sign up at [VirusTotal](https://www.virustotal.com/).
   - Get your free or premium API key.

## Usage

### Setup (One-time)

Create an index on the NSRL database for fast lookups:

```powershell
sqlite3 "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db" "CREATE INDEX idx_file_sha1 ON file(sha1);"
```

This is a one-time operation that significantly speeds up all future scans.

### Quick Start

Scan a directory against the NSRL database:

```bash
python nsrl_vt_checker.py scan --scan_path "C:\Windows\System32" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db"
```

With VirusTotal checks for unknown files:

```bash
python nsrl_vt_checker.py scan --scan_path "C:\Windows\System32" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db" --vt_api_key "YOUR_API_KEY"
```

## Command Reference

### Scan Options

- `--scan_path`: Directory to scan (recursive) - either this or `--file` is required
- `--file`: Single file to scan - either this or `--scan_path` is required
- `--nsrl_db_path`: Path to NSRL SQLite database (optional, uses imported DB if not provided)
- `--vt_api_key`: VirusTotal API key (optional, skips VT checks if omitted)
- `--output`: JSON file for results (default: `scan_report.json`)
- `--unknowns_only`: Only save unknown files to the report (default: saves all)
- `--file_types`: File types to scan (comma-separated, e.g., `exe,dll` or just `exe`; default: `exe,dll,sys`; only applies to directory scans)

### Example Commands

Scan System32 with VirusTotal checks:
```bash
python nsrl_vt_checker.py scan --scan_path "C:\Windows\System32" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db" --vt_api_key "YOUR_API_KEY" --output "results.json"
```

Scan with only unknown files in report:
```bash
python nsrl_vt_checker.py scan --scan_path "C:\Windows\System32" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db" --unknowns_only
```

Scan only .exe files:
```bash
python nsrl_vt_checker.py scan --scan_path "C:\Windows\System32" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db" --file_types "exe"
```

Scan only .exe and .dll files:
```bash
python nsrl_vt_checker.py scan --scan_path "C:\Windows\System32" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db" --file_types "exe,dll"
```

Scan a single file:
```bash
python nsrl_vt_checker.py scan --file "C:\Windows\System32\kernel32.dll" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db"
```

Scan a single file with VirusTotal check:
```bash
python nsrl_vt_checker.py scan --file "C:\Windows\System32\unknown.dll" --nsrl_db_path "j:\NSRL\RDS_2026.03.1_modern_minimal\RDS_2026.03.1_modern_minimal.db" --vt_api_key "YOUR_API_KEY"
```

## Performance Notes

- **File hashing**: Uses PowerShell's `Get-FileHash` for speed
- **Database queries**: Create an index on the SHA-1 column for fast lookups on large databases (160GB+)
- **VirusTotal**: Rate limited to 4 requests/minute (16 second delay per request)

## Output Format

Results are saved as JSON with the following structure:

```json
[
  {
    "path": "C:\\Windows\\System32\\kernel32.dll",
    "sha1": "ABCD1234...",
    "status": "NSRL_KNOWN",
    "vt_check": "Skipped (Known)"
  },
  {
    "path": "C:\\Windows\\System32\\unknown.dll",
    "sha1": "EFGH5678...",
    "status": "UNKNOWN",
    "vt_check": "Found (Malicious: 2)"
  }
]
```

## Files and Targets

- **File Types**: `.exe`, `.dll`, `.sys` files only
- **PE Header Check**: Validates PE "MZ" header before hashing
- **Hash Algorithm**: SHA-1 (40-character hex)
