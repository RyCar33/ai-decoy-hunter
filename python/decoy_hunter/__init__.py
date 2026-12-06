"""AI Decoy Hunter - Core Detection, Rule Exporters & Signature Library."""

from .scanner import DecoyHunter, Finding, ScanReport, load_signatures, merge_signatures
from .exporters import export_to_yara, export_to_sigma

__all__ = [
    "DecoyHunter",
    "Finding",
    "ScanReport",
    "load_signatures",
    "merge_signatures",
    "export_to_yara",
    "export_to_sigma",
]
__version__ = "2.0.1"
