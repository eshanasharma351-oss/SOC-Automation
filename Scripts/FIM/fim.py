
import os
import json
import hashlib
import argparse
import re
import sys
import tempfile

from pathlib import Path


# ==========================================
# CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parent

MONITOR_DIR = BASE_DIR / "monitored_files"
BASELINE_FILE = BASE_DIR / "baseline.json"


# ==========================================
# SHA-256 HASHING
# ==========================================

def calculate_hash(file_path):
    """Calculate SHA-256 hash of a file."""

    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:

            while True:
                chunk = file.read(4096)

                if not chunk:
                    break

                sha256.update(chunk)

        return sha256.hexdigest()

    except OSError as error:
        print(f"[ERROR] Cannot read {file_path}: {error}")
        return None


# ==========================================
# DIRECTORY SCANNING
# ==========================================

def scan_directory(directory):
    """Scan directory and calculate hashes of regular files."""

    file_hashes = {}
    errors = []
    skipped = 0

    def handle_error(error):
        errors.append(str(error))
        print(f"[ERROR] Directory scanning failed: {error}")

    for root, dirs, files in os.walk(
        directory,
        topdown=True,
        followlinks=False,
        onerror=handle_error
    ):

        # Skip symbolic-link directories
        dirs[:] = [
            name for name in dirs
            if not (Path(root) / name).is_symlink()
        ]

        for filename in files:

            file_path = Path(root) / filename

            # Skip symbolic-link files
            if file_path.is_symlink():
                print(f"[SKIPPED] Symbolic link: {file_path}")
                skipped += 1
                continue

            file_hash = calculate_hash(file_path)

            if file_hash is not None:

                relative_path = file_path.relative_to(directory)

                file_hashes[relative_path.as_posix()] = file_hash

            else:
                errors.append(str(file_path))

    return file_hashes, errors, skipped


# ==========================================
# BASELINE CREATION
# ==========================================

def save_baseline(file_hashes):
    """Save file hashes into a JSON baseline."""

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=BASE_DIR,
            delete=False,
            suffix=".tmp"
        ) as temp_file:

            json.dump(file_hashes, temp_file, indent=4)
            temp_path = Path(temp_file.name)

        os.replace(temp_path, BASELINE_FILE)

        print("\n[INFO] Baseline created successfully!")
        print(f"[INFO] Files recorded: {len(file_hashes)}")

        return True

    except OSError as error:

        print(f"[ERROR] Could not save baseline: {error}")

        if temp_path and temp_path.exists():
            temp_path.unlink()

        return False


# ==========================================
# LOAD BASELINE
# ==========================================

def load_baseline():
    """Load and validate the stored baseline."""

    if not BASELINE_FILE.exists():

        print("[ERROR] Baseline not found.")
        print("[INFO] Run python fim.py --init first.")

        return None

    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as file:
            baseline = json.load(file)

        if not isinstance(baseline, dict):
            raise ValueError("Baseline must contain a JSON object.")

        for filename, file_hash in baseline.items():

            if (
                not isinstance(filename, str)
                or not isinstance(file_hash, str)
                or not re.fullmatch(r"[a-fA-F0-9]{64}", file_hash)
            ):
                raise ValueError("Invalid filename or SHA-256 hash.")

        return baseline

    except (OSError, json.JSONDecodeError, ValueError) as error:

        print(f"[ERROR] Could not load baseline: {error}")
        return None


# ==========================================
# FILE COMPARISON
# ==========================================

def compare_files(old_baseline, current_hashes, scan_errors):
    """Detect new, modified, unchanged and deleted files."""

    unchanged = 0
    modified = 0
    new = 0
    deleted = 0

    print("\n========== FIM SCAN RESULTS ==========\n")

    # Check current files
    for filename, current_hash in sorted(current_hashes.items()):

        if filename not in old_baseline:

            print(f"[NEW FILE] {filename}")
            new += 1

        elif old_baseline[filename] != current_hash:

            print(f"[MODIFIED] {filename}")
            modified += 1

        else:

            print(f"[UNCHANGED] {filename}")
            unchanged += 1

    # Detect deleted files
    if scan_errors:

        print("\n[WARNING] Deletion detection skipped.")
        print("[WARNING] Scan was incomplete.")

    else:

        for filename in sorted(old_baseline.keys()):

            if filename not in current_hashes:

                print(f"[DELETED] {filename}")
                deleted += 1

    # Scan summary
    print("\n========== SCAN SUMMARY ==========\n")

    print(f"Total files scanned : {len(current_hashes)}")
    print(f"Unchanged files     : {unchanged}")
    print(f"Modified files      : {modified}")
    print(f"New files           : {new}")
    print(f"Deleted files       : {deleted}")
    print(f"Scan errors         : {len(scan_errors)}")

    print("\n==================================")

    if scan_errors:
        print("[WARNING] Scan completed with errors.")
    else:
        print("[INFO] Scan completed successfully.")


# ==========================================
# INITIALIZE FIM
# ==========================================

def initialize_fim(force=False):
    """Create the initial trusted baseline."""

    if not MONITOR_DIR.is_dir():

        print(f"[ERROR] Monitoring directory not found: {MONITOR_DIR}")
        return False

    if BASELINE_FILE.exists() and not force:

        print("[ERROR] Baseline already exists.")
        print("[INFO] Use --init --force to replace it intentionally.")
        return False

    print("[INFO] Initializing File Integrity Monitoring...")

    file_hashes, errors, skipped = scan_directory(MONITOR_DIR)

    if errors:

        print("[ERROR] Baseline not created because scanning was incomplete.")
        return False

    if not file_hashes:

        print("[WARNING] No regular files found.")

    print(f"[INFO] Files scanned: {len(file_hashes)}")
    print(f"[INFO] Symbolic links skipped: {skipped}")

    return save_baseline(file_hashes)


# ==========================================
# RUN FIM SCAN
# ==========================================

def run_scan():
    """Scan files and compare them with baseline."""

    if not MONITOR_DIR.is_dir():

        print(f"[ERROR] Monitoring directory not found: {MONITOR_DIR}")
        return False

    baseline = load_baseline()

    if baseline is None:
        return False

    print("[INFO] Starting File Integrity Monitoring...")

    current_hashes, errors, skipped = scan_directory(MONITOR_DIR)

    compare_files(baseline, current_hashes, errors)

    print(f"[INFO] Symbolic links skipped: {skipped}")

    return not errors


# ==========================================
# MAIN PROGRAM
# ==========================================

def main():

    parser = argparse.ArgumentParser(
        description="SHA-256 based File Integrity Monitoring Tool"
    )

    group = parser.add_mutually_exclusive_group(required=True)

    group.add_argument(
        "--init",
        action="store_true",
        help="Create the initial file integrity baseline"
    )

    group.add_argument(
        "--scan",
        action="store_true",
        help="Scan files and detect changes"
    )

    parser.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing baseline during initialization"
    )

    args = parser.parse_args()

    if args.force and not args.init:
        parser.error("--force can only be used with --init")

    if args.init:
        success = initialize_fim(force=args.force)

    else:
        success = run_scan()

    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()