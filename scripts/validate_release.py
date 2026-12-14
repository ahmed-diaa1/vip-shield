"""Lightweight pre-release checks for the VIP Shield academic prototype."""
from pathlib import Path
import ast
import sys

ROOT = Path(__file__).resolve().parents[1]
errors = []
for path in ROOT.rglob('*.py'):
    if any(part in {'.venv', '__pycache__', '.pytest_cache'} for part in path.parts):
        continue
    try:
        ast.parse(path.read_text(encoding='utf-8'))
    except Exception as exc:
        errors.append(f'{path.relative_to(ROOT)}: {exc}')
for required in ('README.md', 'requirements.txt', 'docs/THREAT_MODEL.md', 'docs/REAL_DATA_PROTOCOL.md'):
    if not (ROOT / required).is_file():
        errors.append(f'Missing required file: {required}')
if errors:
    print('RELEASE CHECK FAILED')
    print('\n'.join(errors))
    sys.exit(1)
print('Release source check passed. Run pytest and manually verify the application before presenting.')
