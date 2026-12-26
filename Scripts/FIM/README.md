# File Integrity Monitoring (FIM) Tool

A Python-based File Integrity Monitoring tool that uses SHA-256 hashing to monitor files and detect unexpected changes.

It creates a baseline of monitored files, compares their current hashes against the saved baseline, and identifies modified, new, deleted, and unchanged files.

## Objective

File Integrity Monitoring (FIM) helps identify changes to files that may indicate unauthorized modifications or suspicious activity.

This project demonstrates a basic FIM workflow by calculating SHA-256 hashes, storing them in a local JSON baseline, and comparing them during subsequent scans.

## Features

- Calculates SHA-256 hashes using Python's `hashlib`
- Creates and stores file baselines in JSON format
- Recursively scans monitored directories
- Detects modified files
- Detects newly created files
- Detects deleted files
- Identifies unchanged files
- Handles inaccessible files and invalid baseline data
- Skips symbolic links
- Provides scan summaries
- Supports command-line operations using `argparse`

## How it works

```text
Monitored Directory
        ↓
Calculate SHA-256 Hashes
        ↓
Create and Store Baseline
        ↓
Scan Files During Subsequent Runs
        ↓
Compare Current Hashes with Baseline
        ↓
Identify File Changes
        ↓
Display Detection Results and Scan Summary
```

## Project structure

```text
FIM/
├── fim.py
├── baseline.json
├── monitored_files/
│   ├── config.txt
│   └── newfile.txt
├── evidence/
│   ├── 01-baseline-creation.png
│   ├── 02-unchanged-detection.png
│   ├── 03-modified-detection.png
│   ├── 04-new-file-detection.png
│   ├── 05-deleted-detection.png
│   └── 06-scan-summary.png
└── README.md
```

## Requirements

- Python 3.8 or newer
- No external Python packages are required

## Usage

Navigate to the FIM project directory:

```bash
cd FIM
```

### 1. Create a baseline

```bash
python fim.py --init
```

Calculates the SHA-256 hashes of files inside the monitored directory and stores them in `baseline.json`.

### 2. Scan for file changes

```bash
python fim.py --scan
```

Compares the current file hashes against the saved baseline and reports detected changes.

### 3. Force baseline recreation

```bash
python fim.py --init --force
```

Replaces the existing baseline with the current state of monitored files.

**Note:** Recreating the baseline resets the reference state. Use `--force` carefully.

## Detection results

| Result | Meaning |
|---|---|
| `UNCHANGED` | File hash matches the saved baseline |
| `MODIFIED` | Existing file content has changed |
| `NEW FILE` | File was created after baseline creation |
| `DELETED` | File existed in the baseline but is now missing |
| `ERROR` | File or directory could not be processed successfully |

## Error handling

The tool includes basic error handling for:

- Inaccessible files during hashing
- Invalid or corrupted JSON baseline data
- Directory scanning errors
- Incomplete scans that could otherwise produce false deletion alerts

If scanning errors occur, deletion detection is skipped to reduce the risk of incorrectly reporting inaccessible files as deleted.

## Evidence

### Baseline creation

![Baseline creation](evidence/01-baseline-creation.png)

### Unchanged file detection

![Unchanged detection](evidence/02-unchanged-detection.png)

### Modified file detection

![Modified detection](evidence/03-modified-detection.png)

### New file detection

![New file detection](evidence/04-new-file-detection.png)

### Deleted file detection

![Deleted file detection](evidence/05-deleted-detection.png)

### Final scan summary

![Scan summary](evidence/06-scan-summary.png)

## Skills demonstrated

- File integrity monitoring
- SHA-256 hashing
- Python scripting
- File and directory handling
- JSON data handling
- Baseline creation and comparison
- Change detection
- Error handling
- Command-line tool development
- Basic security monitoring concepts

## SOC relevance

File Integrity Monitoring is useful in security operations for identifying unexpected changes to important files and configurations.

This project demonstrates foundational SOC concepts such as:

- Monitoring file integrity
- Identifying unexpected file modifications
- Detecting newly created or deleted files
- Using hash-based verification
- Generating structured detection results

## Limitations

- Performs manual, on-demand scans rather than real-time monitoring.
- Stores the baseline locally without independent protection against tampering.
- Detects content changes but cannot determine whether they are malicious.
- Does not automatically investigate or respond to detected changes.
- Intended for learning and demonstration, not production deployment.

## Planned improvements

- Real-time file monitoring
- Alert logging with timestamps
- Baseline protection and integrity verification
- Integration with SIEM platforms such as Wazuh
- Automated alert generation
- Configurable monitoring directories

## References

- [Python `hashlib` documentation](https://docs.python.org/3/library/hashlib.html) — used for SHA-256 hash calculation.
- [Python `os` documentation](https://docs.python.org/3/library/os.html) — used for directory traversal and file operations.
- [Python `json` documentation](https://docs.python.org/3/library/json.html) — used for storing and loading baseline data.
- [Python `pathlib` documentation](https://docs.python.org/3/library/pathlib.html) — used for filesystem path handling.
- [Python `argparse` documentation](https://docs.python.org/3/library/argparse.html) — used for command-line argument parsing.
- [NIST FIPS 180-4 – Secure Hash Standard](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) — defines SHA-256 and other secure hash algorithms.