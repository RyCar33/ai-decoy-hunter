# ai-decoy-hunter (Python package)

Python package for the AI Decoy Hunter toolkit: a multi-ecosystem signature
library, regex + AST scanning engine, and YARA/Sigma rule exporters for
hunting AI decoy code sequences, canary credentials, Unicode steganography
traps, agent prompt tripwires, and web/SQL/Linux deception artifacts.

## Install

```bash
pip install ./python
```

The 31-rule signature library ships inside the package as package data
(`decoy_hunter/data/decoy_signatures.json`), so the installed `decoy-hunter`
CLI works without the repository tree.

## Usage

```bash
# Scan files or directories
decoy-hunter --surface all ./target_repo

# Fail CI when decoys are found (exit 1); operational errors exit 2
decoy-hunter --fail-on-findings ./target_repo

# Export SIEM rules
decoy-hunter --export-yara decoy_signatures.yar
decoy-hunter --export-sigma decoy_signatures_sigma.yml
```

```python
from decoy_hunter.scanner import DecoyHunter

hunter = DecoyHunter(target_surface="all")
report = hunter.scan_text("token = 'sk-ant-canary-1234567890abcdef'")
print(report.verdict)  # QUARANTINE
```

See the repository root `README.md` for the full taxonomy, agent guardrail,
web scanner, shell scanner, and SQL audit documentation. MIT licensed.
