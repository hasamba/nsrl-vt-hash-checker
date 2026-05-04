import os
import sys
import subprocess
import sqlite3
import csv
import argparse
import time
import json
import requests
import tempfile
import shutil
from datetime import datetime
from pathlib import Path

# Database config
DB_NAME = "nsrl_hashes.db"
WHITELIST_DB_NAME = "whitelist.db"
NSRL_DB_PATH = None  # Set during scan if using original NSRL database
# VirusTotal Public API limit: 4 requests/min = 15s per request. Safe margin: 16s.
VT_DELAY_SECONDS = 16

def load_env_file():
    """Load environment variables from .env file if it exists."""
    env_file = os.path.join(os.path.dirname(__file__), '.env')
    if os.path.exists(env_file):
        try:
            with open(env_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#') and '=' in line:
                        key, value = line.split('=', 1)
                        os.environ[key.strip()] = value.strip()
            print("[*] Loaded environment variables from .env file")
        except Exception as e:
            print(f"[!] Warning: Could not load .env file: {e}")

def get_vt_api_key(cli_key=None):
    """Get VT API key from CLI argument or .env file."""
    if cli_key:
        return cli_key
    return os.environ.get('VT_API_KEY')

def get_file_hash(filepath):
    """Calculates SHA-1 hash of a file using PowerShell Get-FileHash."""
    try:
        # Check for PE header (MZ)
        with open(filepath, 'rb') as f:
            header = f.read(2)
            if header != b'MZ':
                return None

        # Use PowerShell's Get-FileHash for speed
        cmd = f'powershell -Command "Get-FileHash -Path \'{filepath}\' -Algorithm SHA1 | Select-Object -ExpandProperty Hash"'
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if result.returncode == 0:
            return result.stdout.strip().upper()
        else:
            return None
    except (PermissionError, OSError, subprocess.TimeoutExpired):
        return None

def init_db():
    """Initializes the SQLite database."""
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS nsrl (sha1 TEXT PRIMARY KEY)''')
    # Speed optimizations
    c.execute("PRAGMA synchronous = OFF")
    c.execute("PRAGMA journal_mode = MEMORY")
    conn.commit()
    return conn

def init_whitelist_db():
    """Initializes the whitelist database."""
    conn = sqlite3.connect(WHITELIST_DB_NAME)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS whitelist (sha1 TEXT PRIMARY KEY, description TEXT)''')
    c.execute("CREATE INDEX IF NOT EXISTS idx_whitelist_sha1 ON whitelist(sha1)")
    c.execute("PRAGMA synchronous = OFF")
    c.execute("PRAGMA journal_mode = MEMORY")
    conn.commit()
    return conn

def add_whitelist_hashes(file_path):
    """Add hashes from a CSV/text file to the whitelist database."""
    print(f"[*] Adding hashes to whitelist from {file_path}...")
    conn = init_whitelist_db()
    c = conn.cursor()

    count = 0
    start_time = time.time()

    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                parts = line.split(',')
                sha1 = parts[0].strip().upper()

                # Validate SHA-1 (40 hex characters)
                if len(sha1) == 40 and all(c in '0123456789ABCDEF' for c in sha1):
                    description = parts[1].strip() if len(parts) > 1 else ""
                    try:
                        c.execute("INSERT OR IGNORE INTO whitelist (sha1, description) VALUES (?, ?)", (sha1, description))
                        count += 1
                    except Exception:
                        continue
                else:
                    if line:
                        print(f"[!] Warning: Invalid hash format at line {line_num}: {line[:40]}")

    except FileNotFoundError:
        print(f"[!] File not found: {file_path}")
        return
    except Exception as e:
        print(f"[!] Error reading file: {e}")
        return

    conn.commit()
    end_time = time.time()
    print(f"[*] Added {count} hashes to whitelist in {end_time - start_time:.2f} seconds.")
    conn.close()

def scan_iso_to_whitelist(iso_path):
    """Extract and scan all PE files from ISO image, adding hashes to whitelist."""
    print(f"[*] Scanning ISO file: {iso_path}...")

    if not os.path.exists(iso_path):
        print(f"[!] Error: ISO file not found: {iso_path}")
        return

    # Mount ISO to temporary directory
    temp_dir = tempfile.mkdtemp(prefix="iso_scan_")
    print(f"[*] Mounting ISO to temporary directory: {temp_dir}")

    try:
        # Try to mount using PowerShell (Windows)
        mount_cmd = f'powershell -Command "Mount-DiskImage -ImagePath \'{iso_path}\' -PassThru | Get-Volume | Get-DriveLetter | Select-Object -ExpandProperty DriveLetter"'
        result = subprocess.run(mount_cmd, capture_output=True, text=True, timeout=30)

        if result.returncode != 0:
            print(f"[!] Error mounting ISO: {result.stderr}")
            shutil.rmtree(temp_dir)
            return

        drive_letter = result.stdout.strip()
        if not drive_letter:
            print("[!] Error: Could not get drive letter for mounted ISO")
            shutil.rmtree(temp_dir)
            return

        iso_mount_path = f"{drive_letter}:\\"
        print(f"[*] ISO mounted at: {iso_mount_path}")

        # Scan all PE files and add to whitelist
        extensions = ('.exe', '.dll', '.sys')
        conn = init_whitelist_db()
        c = conn.cursor()

        count = 0
        start_time = time.time()

        for root, dirs, files in os.walk(iso_mount_path):
            for file in files:
                if file.lower().endswith(extensions):
                    filepath = os.path.join(root, file)
                    print(f"[*] Hashing: {filepath}")

                    file_hash = get_file_hash(filepath)

                    if file_hash:
                        try:
                            c.execute("INSERT OR IGNORE INTO whitelist (sha1, description) VALUES (?, ?)",
                                    (file_hash, f"ISO: {iso_path}"))
                            count += 1
                            if count % 100 == 0:
                                conn.commit()
                                print(f"[*] Added {count} hashes so far...")
                        except Exception:
                            continue

        conn.commit()
        end_time = time.time()
        print(f"[*] Scan complete. Added {count} hashes from ISO in {end_time - start_time:.2f} seconds.")
        conn.close()

    except subprocess.TimeoutExpired:
        print("[!] Error: ISO mount operation timed out")
    except Exception as e:
        print(f"[!] Error scanning ISO: {e}")
    finally:
        # Unmount ISO
        try:
            unmount_cmd = f'powershell -Command "Dismount-DiskImage -ImagePath \'{iso_path}\' -Confirm:$false"'
            subprocess.run(unmount_cmd, capture_output=True, timeout=30)
            print("[*] ISO unmounted")
        except Exception as e:
            print(f"[!] Warning: Could not unmount ISO: {e}")

        # Clean up temp directory
        shutil.rmtree(temp_dir, ignore_errors=True)

def import_nsrl(nsrl_path):
    """Imports NSRL hashes from a CSV/Text file or SQLite database."""
    print(f"[*] Initializing database from {nsrl_path}...")

    # Check if source is SQLite database
    if nsrl_path.lower().endswith('.db'):
        import_nsrl_from_sqlite(nsrl_path)
    else:
        import_nsrl_from_csv(nsrl_path)

def import_nsrl_from_sqlite(nsrl_path: str) -> None:
    """Imports NSRL hashes from a SQLite database."""
    print(f"[*] Detected SQLite database. Importing from {nsrl_path}...")

    try:
        source_conn = sqlite3.connect(nsrl_path)
        source_cursor = source_conn.cursor()

        # Get table names
        source_cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = source_cursor.fetchall()

        if not tables:
            print("[!] Error: No tables found in SQLite database")
            return

        print(f"[*] Found tables: {[t[0] for t in tables]}")

        # Try to find hash column
        table_name = tables[0][0]
        source_cursor.execute(f"PRAGMA table_info({table_name})")
        columns = source_cursor.fetchall()
        column_names = [col[1].lower() for col in columns]

        print(f"[*] Columns in '{table_name}': {[col[1] for col in columns]}")

        # Find SHA-1 column
        sha1_col = None
        for col_name in column_names:
            if 'sha' in col_name and ('1' in col_name or col_name == 'sha'):
                sha1_col = col_name
                break

        if not sha1_col:
            # Try first column as fallback
            if columns:
                sha1_col = columns[0][1]
                print(f"[*] Using first column '{sha1_col}' as hash column")

        if not sha1_col:
            print("[!] Error: Could not find SHA-1 column")
            return

        # Initialize target database
        target_conn = init_db()
        target_cursor = target_conn.cursor()

        # Batch import
        batch_size = 10000
        batch = []
        count = 0
        start_time = time.time()

        source_cursor.execute(f"SELECT COUNT(*) FROM {table_name}")
        total_rows = source_cursor.fetchone()[0]
        print(f"[*] Total rows to import: {total_rows}")

        source_cursor.execute(f"SELECT {sha1_col} FROM {table_name}")

        for row in source_cursor:
            try:
                sha1 = str(row[0]).strip().upper()
                if len(sha1) == 40 and all(c in '0123456789ABCDEF' for c in sha1):
                    batch.append((sha1,))

                if len(batch) >= batch_size:
                    target_cursor.executemany("INSERT OR IGNORE INTO nsrl (sha1) VALUES (?)", batch)
                    target_conn.commit()
                    count += len(batch)
                    print(f"\r[*] Imported {count}/{total_rows} hashes...", end='', flush=True)
                    batch = []
            except Exception:
                continue

        # Final batch
        if batch:
            target_cursor.executemany("INSERT OR IGNORE INTO nsrl (sha1) VALUES (?)", batch)
            target_conn.commit()
            count += len(batch)

        end_time = time.time()
        print(f"\n[*] Import complete. {count} unique hashes added in {end_time - start_time:.2f} seconds.")

        print("[*] Optimizing database...")
        target_cursor.execute("VACUUM")
        target_conn.close()
        source_conn.close()

    except Exception as e:
        print(f"[!] Error during SQLite import: {e}")
        import traceback
        traceback.print_exc()

def import_nsrl_from_csv(nsrl_path: str) -> None:
    """Imports NSRL hashes from a CSV/Text file into the database."""
    conn = init_db()
    c = conn.cursor()

    count = 0
    start_time = time.time()

    try:
        with open(nsrl_path, 'r', encoding='utf-8', errors='ignore') as f:
            # Read header
            header_line = f.readline().strip()

            # Simple heuristic to handle quoted CSVs which is typical for NSRL
            # If the first line contains quotes, we use csv module, otherwise split
            use_csv = '"' in header_line

            # Reset file pointer
            f.seek(0)

            reader = None
            sha1_index = -1

            if use_csv:
                reader = csv.reader(f)
                headers = next(reader)
            else:
                # Assuming comma doesn't exist in fields if not quoted, but NSRL is usually safe
                headers = header_line.split(',')
                # Consume header if we are iterating manually
                f.readline()

            # Find SHA-1 column
            lower_headers = [h.strip().lower().replace('"', '') for h in headers]

            target_cols = ['sha-1', 'sha1']
            for target in target_cols:
                if target in lower_headers:
                    sha1_index = lower_headers.index(target)
                    break

            if sha1_index == -1:
                print(f"[!] Error: Could not find 'SHA-1' or 'SHA1' column in header: {headers}")
                return

            print(f"[*] Found SHA-1 column at index {sha1_index}. Importing...")

            # Prepare batch insert
            batch_size = 10000
            batch = []

            iterator = reader if use_csv else f

            for row in iterator:
                try:
                    if not use_csv:
                        # Manual split if not using CSV reader
                        row = row.strip().split(',')

                    if len(row) > sha1_index:
                        sha1 = row[sha1_index].strip().replace('"', '').upper()
                        # Basic validation for SHA-1 length
                        if len(sha1) == 40:
                            batch.append((sha1,))

                    if len(batch) >= batch_size:
                        c.executemany("INSERT OR IGNORE INTO nsrl (sha1) VALUES (?)", batch)
                        conn.commit()
                        batch = []
                        count += 10000
                        print(f"\r[*] Imported {count} hashes...", end='', flush=True)

                except Exception:
                    continue # Skip malformed lines

            # Final batch
            if batch:
                c.executemany("INSERT OR IGNORE INTO nsrl (sha1) VALUES (?)", batch)
                conn.commit()
                count += len(batch)

    except FileNotFoundError:
        print(f"[!] File not found: {nsrl_path}")
        return
    except Exception as e:
        print(f"\n[!] Error during import: {e}")
        return

    end_time = time.time()
    print(f"\n[*] Import complete. {count} unique hashes added in {end_time - start_time:.2f} seconds.")

    # Create index if it didn't exist (primary key makes an index, but good to be sure)
    print("[*] Optimizing database...")
    c.execute("VACUUM")
    conn.close()

def ensure_index(conn, table_name, column_name):
    """Create index on table if it doesn't exist."""
    try:
        cur = conn.cursor()
        index_name = f"idx_{table_name}_{column_name}"
        cur.execute(f"CREATE INDEX IF NOT EXISTS {index_name} ON {table_name}({column_name})")
        conn.commit()
    except Exception as e:
        print(f"[!] Warning: Could not create index: {e}")

def is_in_whitelist(sha1):
    """Check if hash is in whitelist database."""
    try:
        if not os.path.exists(WHITELIST_DB_NAME):
            return False
        conn = sqlite3.connect(WHITELIST_DB_NAME)
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM whitelist WHERE sha1 = ? LIMIT 1", (sha1,))
        result = cur.fetchone() is not None
        conn.close()
        return result
    except Exception:
        return False

def _resolve_nsrl_table(nsrl_conn, sha1_col="sha1"):
    """Find a TABLE (not view) in the NSRL DB that has the sha1 column.

    NSRL modern.db has multiple tables (METADATA, FILE which is a view, etc.).
    We must target the base table that actually stores the hash, otherwise
    queries hit the wrong table and every lookup misses.
    """
    cur = nsrl_conn.cursor()
    # Prefer METADATA (NSRL modern schema convention), then any table containing sha1.
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [row[0] for row in cur.fetchall()]

    preferred_order = ["METADATA", "metadata", "FILE", "file"]
    ordered = [t for t in preferred_order if t in tables] + \
              [t for t in tables if t not in preferred_order]

    for table in ordered:
        cur.execute(f"PRAGMA table_info({table})")
        cols = [row[1].lower() for row in cur.fetchall()]
        if sha1_col.lower() in cols:
            return table
    return None


def is_known_hash(conn, sha1, nsrl_conn=None, sha1_col="sha1"):
    # Check whitelist first (fastest)
    if is_in_whitelist(sha1):
        return True

    if nsrl_conn:
        # Resolve the correct base table once and cache it on the function.
        if not hasattr(is_known_hash, '_table_name'):
            table_name = _resolve_nsrl_table(nsrl_conn, sha1_col)
            if not table_name:
                print(f"[!] Error: No table with column '{sha1_col}' found in NSRL DB")
                is_known_hash._table_name = None
                return False
            is_known_hash._table_name = table_name
            ensure_index(nsrl_conn, table_name, sha1_col)
            print(f"[*] NSRL lookups will use table: {table_name}")

        table_name = is_known_hash._table_name
        if not table_name:
            return False

        cur = nsrl_conn.cursor()
        # NSRL modern.db stores sha1 lowercase; PowerShell Get-FileHash returns
        # uppercase. SQLite TEXT comparison is case-sensitive, so lowercase the
        # probe (not the column — that would defeat the index).
        cur.execute(f"SELECT 1 FROM {table_name} WHERE {sha1_col} = ? LIMIT 1", (sha1.lower(),))
        return cur.fetchone() is not None
    else:
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM nsrl WHERE sha1 = ? LIMIT 1", (sha1,))
        return cur.fetchone() is not None

def query_virustotal(api_key, sha1):
    """Queries VirusTotal API for a hash."""
    url = f"https://www.virustotal.com/api/v3/files/{sha1}"
    headers = {
        "x-apikey": api_key
    }
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            return {"status": "found", "malicious": malicious, "stats": stats}
        elif response.status_code == 404:
            return {"status": "not_found", "malicious": 0}
        elif response.status_code == 429:
             return {"status": "rate_limit"}
        else:
            return {"status": "error", "code": response.status_code}
    except Exception as e:
        return {"status": "error", "message": str(e)}

def scan_system(scan_path, vt_key, output_file, unknowns_only=False, nsrl_db_path=None, file_types=None, single_file=None):
    nsrl_conn = None

    # Try to use original NSRL database if provided
    if nsrl_db_path and os.path.exists(nsrl_db_path):
        try:
            nsrl_conn = sqlite3.connect(nsrl_db_path)
            print(f"[*] Using NSRL database: {nsrl_db_path}")
        except Exception as e:
            print(f"[!] Warning: Could not open NSRL database: {e}")
            nsrl_conn = None
    elif os.path.exists(DB_NAME):
        # Fall back to imported database
        print(f"[*] Using local NSRL database: {DB_NAME}")
    else:
        print(f"[!] Error: No NSRL database found. Please provide --nsrl_db_path or run 'import' command first.")
        return

    results = []

    start_time = datetime.now()
    if single_file:
        print(f"[*] Starting scan of file {single_file} at {start_time}")
    else:
        print(f"[*] Starting scan of {scan_path} at {start_time}")

    processed_count = 0
    unknown_count = 0
    malicious_candidates = 0

    if file_types:
        extensions = tuple(f".{ext.lower()}" if not ext.startswith('.') else ext.lower() for ext in file_types.split(','))
    else:
        extensions = ('.exe', '.dll', '.sys')

    if not single_file:
        print(f"[*] Scanning for file types: {', '.join(extensions)}")

    try:
        # If scanning a single file, process it directly
        if single_file:
            if not os.path.exists(single_file):
                print(f"[!] Error: File not found: {single_file}")
                return

            filepath = single_file
            print(f"[*] Scanning: {filepath}")
            file_hash = get_file_hash(filepath)

            if file_hash:
                processed_count += 1
                is_known = is_known_hash(None, file_hash, nsrl_conn)

                if is_known:
                    status = "NSRL_KNOWN"
                    vt_result = "Skipped (Known)"
                else:
                    status = "UNKNOWN"
                    unknown_count += 1

                    if vt_key:
                        print(f"\n[?] Unknown hash found: {file_hash}. Querying VirusTotal...", end='')
                        vt_res = query_virustotal(vt_key, file_hash)

                        if vt_res['status'] == 'rate_limit':
                            print("\n[!] VT Rate limit reached. Waiting 60s...")
                            time.sleep(60)
                            vt_res = query_virustotal(vt_key, file_hash)

                        if vt_res['status'] == 'found':
                            mal_count = vt_res['malicious']
                            vt_result = f"Found (Malicious: {mal_count})"
                            if mal_count > 0:
                                malicious_candidates += 1
                                print(f" -> [!] MALICIOUS ({mal_count} engines)")
                            else:
                                print(" -> Clean")
                        elif vt_res['status'] == 'not_found':
                            vt_result = "Not Found in VT"
                            print(" -> Not found in VT")
                        else:
                            vt_result = f"Error: {vt_res.get('code') or vt_res.get('message')}"
                            print(f" -> API Error")

                        time.sleep(VT_DELAY_SECONDS)
                    else:
                        vt_result = "Skipped (No Key)"

                entry = {
                    "path": filepath,
                    "sha1": file_hash,
                    "status": status,
                    "vt_check": vt_result
                }

                if not unknowns_only or status == "UNKNOWN":
                    results.append(entry)
            else:
                print(f"[!] Could not hash file (not a valid PE file or permission denied)")
        else:
            # Directory scan
            for root, dirs, files in os.walk(scan_path):
                for file in files:
                    if file.lower().endswith(extensions):
                        filepath = os.path.join(root, file)
                        processed_count += 1

                        print(f"[*] Scanning: {filepath}")

                        file_hash = get_file_hash(filepath)

                        if not file_hash:
                            # Not a PE file or unreadable
                            continue

                        # Check NSRL database
                        is_known = is_known_hash(None, file_hash, nsrl_conn)

                        if is_known:
                            status = "NSRL_KNOWN"
                            vt_result = "Skipped (Known)"
                        else:
                            status = "UNKNOWN"
                            unknown_count += 1

                            # Check VT
                            if vt_key:
                                print(f"\n[?] Unknown hash found: {file_hash}. Querying VirusTotal...", end='')
                                vt_res = query_virustotal(vt_key, file_hash)

                                if vt_res['status'] == 'rate_limit':
                                    print("\n[!] VT Rate limit reached. Waiting 60s...")
                                    time.sleep(60)
                                    vt_res = query_virustotal(vt_key, file_hash)

                                if vt_res['status'] == 'found':
                                    mal_count = vt_res['malicious']
                                    vt_result = f"Found (Malicious: {mal_count})"
                                    if mal_count > 0:
                                        malicious_candidates += 1
                                        print(f" -> [!] MALICIOUS ({mal_count} engines)")
                                    else:
                                        print(" -> Clean")
                                elif vt_res['status'] == 'not_found':
                                    vt_result = "Not Found in VT"
                                    print(" -> Not found in VT")
                                else:
                                    vt_result = f"Error: {vt_res.get('code') or vt_res.get('message')}"
                                    print(f" -> API Error")

                                # Rate limit sleep
                                time.sleep(VT_DELAY_SECONDS)
                            else:
                                vt_result = "Skipped (No Key)"
                                print(" -> Unknown (No VT Key)")

                        # Record Result
                        entry = {
                            "path": filepath,
                            "sha1": file_hash,
                            "status": status,
                            "vt_check": vt_result
                        }

                        if unknowns_only:
                            if status == "UNKNOWN":
                                results.append(entry)
                        else:
                            results.append(entry)

    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
    
    # Save Report
    with open(output_file, 'w') as f:
        json.dump(results, f, indent=4)
        
    print(f"\n\n[*] Scan Complete.")
    print(f"    - Files Processed: {processed_count}")
    print(f"    - Unknown Files: {unknown_count}")
    if vt_key:
        print(f"    - Potential Malicious (VT > 0): {malicious_candidates}")
    print(f"    - Report saved to: {output_file}")

def main():
    parser = argparse.ArgumentParser(description="NSRL & VirusTotal File Checker")
    subparsers = parser.add_subparsers(dest='command', required=True)

    # Import Command
    import_parser = subparsers.add_parser('import', help='Import NSRL hashes from file')
    import_parser.add_argument('--nsrl_path', required=True, help='Path to NSRL text/csv file')

    # Whitelist Command
    whitelist_parser = subparsers.add_parser('whitelist', help='Add hashes to whitelist database')
    whitelist_parser.add_argument('--add', help='Path to CSV/text file with hashes to add to whitelist')
    whitelist_parser.add_argument('--iso', help='Path to ISO image file to scan and add to whitelist')

    # Lookup Command (debug helper to verify DB lookups without hashing a file)
    lookup_parser = subparsers.add_parser('lookup', help='Look up a SHA-1 hash directly in the NSRL DB')
    lookup_parser.add_argument('--sha1', required=True, help='SHA-1 hash (uppercase or lowercase)')
    lookup_parser.add_argument('--nsrl_db_path', required=True, help='Path to NSRL SQLite database')

    # Scan Command
    scan_parser = subparsers.add_parser('scan', help='Scan directory or file for PE files')
    scan_parser.add_argument('--scan_path', help='Root directory to scan (use either --scan_path or --file)')
    scan_parser.add_argument('--file', help='Single file to scan (use either --scan_path or --file)')
    scan_parser.add_argument('--nsrl_db_path', help='Path to NSRL SQLite database (Optional - uses imported DB if not provided)')
    scan_parser.add_argument('--vt_api_key', help='VirusTotal API Key (Optional)')
    scan_parser.add_argument('--output', default='scan_report.json', help='Output JSON file path')
    scan_parser.add_argument('--unknowns_only', action='store_true', help='Only save unknown files to report')
    scan_parser.add_argument('--file_types', help='File types to scan (comma-separated, e.g., "exe,dll" or just "exe")')

    args = parser.parse_args()

    if args.command == 'import':
        import_nsrl(args.nsrl_path)
    elif args.command == 'whitelist':
        if args.add:
            add_whitelist_hashes(args.add)
        elif args.iso:
            scan_iso_to_whitelist(args.iso)
        else:
            print("[!] Error: Please provide either --add or --iso")
            sys.exit(1)
    elif args.command == 'lookup':
        if not os.path.exists(args.nsrl_db_path):
            print(f"[!] Error: NSRL database not found: {args.nsrl_db_path}")
            sys.exit(1)
        nsrl_conn = sqlite3.connect(args.nsrl_db_path)
        sha1 = args.sha1.strip().upper()
        if len(sha1) != 40 or not all(c in '0123456789ABCDEF' for c in sha1):
            print(f"[!] Error: '{args.sha1}' is not a valid SHA-1 hash (40 hex chars)")
            sys.exit(1)
        found = is_known_hash(None, sha1, nsrl_conn)
        print(f"[*] Hash {sha1} -> {'NSRL_KNOWN' if found else 'UNKNOWN'}")
        nsrl_conn.close()
    elif args.command == 'scan':
        if not args.scan_path and not args.file:
            print("[!] Error: Please provide either --scan_path or --file")
            sys.exit(1)
        # Get VT API key from CLI or .env file
        vt_key = get_vt_api_key(args.vt_api_key)
        scan_system(args.scan_path, vt_key, args.output, args.unknowns_only, args.nsrl_db_path, args.file_types, args.file)

if __name__ == "__main__":
    load_env_file()
    main()
