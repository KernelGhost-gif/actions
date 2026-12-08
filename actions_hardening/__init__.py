"""GitHub Actions workflow supply-chain and security analysis."""

from .models import Finding
from .scanner import scan_paths, scan_workflow

__all__ = ["Finding", "scan_paths", "scan_workflow"]
__version__ = "0.1.0"
