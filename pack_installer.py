#!/usr/bin/env python3
"""Generate a standalone installer from the readable files in this repository."""
from pathlib import Path
import base64
import gzip
import hashlib
import io
import tarfile
import textwrap

root = Path(__file__).resolve().parent
mapping = {'LICENSE': 'LICENSE'}
for name in ('panel.py', 'index.html', 'style.css', 'app.js'):
    mapping['panel/' + name] = name
for name in ('access_policy.rs', 'allowlist.patch', 'smoke_test.py'):
    mapping['server/' + name] = name
raw = io.BytesIO()
with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as tar:
    for path, source in sorted(mapping.items()):
        data = (root / source).read_bytes()
        entry = tarfile.TarInfo(path)
        entry.size = len(data)
        entry.mode = 0o644
        entry.mtime = 0
        tar.addfile(entry, io.BytesIO(data))
payload = gzip.compress(raw.getvalue(), compresslevel=9, mtime=0)
encoded = '\n'.join(textwrap.wrap(base64.b64encode(payload).decode('ascii'), 76))
template = (root / 'fresh-install-template.sh').read_text(encoding='utf-8')
assert template.count('__PAYLOAD_BASE64__') == 1
assert template.count('__PAYLOAD_SHA256__') == 1
result = template.replace('__PAYLOAD_BASE64__', encoded).replace('__PAYLOAD_SHA256__', hashlib.sha256(payload).hexdigest())
(root / 'rustdesk-fresh-install.sh').write_text(result, encoding='utf-8', newline='\n')
print('Built rustdesk-fresh-install.sh')
