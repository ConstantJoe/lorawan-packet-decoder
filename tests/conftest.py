import sys
from pathlib import Path

# The modules in src/ import each other by bare name (e.g. "from crypto_utils import ..."),
# so both the project root and src/ must be importable.
ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
