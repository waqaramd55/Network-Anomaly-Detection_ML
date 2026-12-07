"""Makes the project root importable in tests (so `import engine` works from any folder)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
