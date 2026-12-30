#!/usr/bin/env python3
import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import tempfile
import socket
import sqlite3
import subprocess
import threading
import time
from datetime import datetime, timezone
from contextlib import contextmanager, closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
STATE = Path(os.environ.get('STATE_DIRECTORY', '/var/lib/rustdesk-panel')) / 'panel.sqlite3'
ACCESS = STATE.with_name('access.json')
DENIED = Path('/var/log/rustdesk/denied.log')
POLICY_LOCK = threading.RLock()
MAX_POLICY = 1048576
# The existing server uses its non-loopback local IPv4 for online queries.
HBBS_ADDRESS = os.environ.get('PANEL_HBBS_ADDRESS', '')
RUSTDESK_DB = 'file:/var/lib/rustdesk/db_v2.sqlite3?mode=ro'
PASSWORD_HASH = os.environ.get('PANEL_PASSWORD_HASH', '')
def valid_host(host):
    match = re.fullmatch(r'(?:127\.0\.0\.1|localhost):([1-9][0-9]{0,4})', host.lower())
    return bool(match and int(match.group(1)) <= 65535)  # allow alternate local SSH tunnel ports
LOCK = threading.Lock()
SNAPSHOT = {'devices': [], 'updated': None, 'error': 'Первый опрос…', 'presence_error': None, 'services': {}}
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

@contextmanager
def local_db():
    db = sqlite3.connect(STATE, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        with db: yield db
    finally: db.close()

def setup():
    with local_db() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS device(id TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '',
          team TEXT NOT NULL DEFAULT '', last_seen TEXT, observed TEXT);
        CREATE TABLE IF NOT EXISTS event(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
          id TEXT NOT NULL, message TEXT NOT NULL);
        ''')

def policy_read():
    with ACCESS.open('rb') as f: raw = f.read(MAX_POLICY + 1)
    if len(raw) > MAX_POLICY: raise ValueError('Access file too large')
    d = json.loads(raw)
    if not isinstance(d, dict) or not all(isinstance(k, str) and type(v) is bool for k,v in d.items()):
        raise ValueError('Invalid policy')
    return d

def policy_write(rules):
    raw = json.dumps(rules, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
    if len(raw) > MAX_POLICY: raise ValueError('Список слишком велик')
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=ACCESS.parent, prefix='.access-', delete=False) as f:
            temp = Path(f.name)
            # hbbs is a separate non-root user in the rustdesk-panel supplementary group.
            if hasattr(os, 'fchmod'): os.fchmod(f.fileno(), 0o640)
            else: os.chmod(temp, 0o640)
            f.write(raw); f.flush(); os.fsync(f.fileno())
        os.replace(temp, ACCESS)
    finally:
        if temp is not None and temp.exists(): temp.unlink()

def read_denials():
    try:
        with DENIED.open('rb') as f:
            length = f.seek(0, 2)
            start = max(0, length-65536); f.seek(start)
            if start: f.readline()
            lines = f.read().splitlines()[-100:]
        events = []
        for line in reversed(lines):
            try:
                obj = json.loads(line)
                if not isinstance(obj, dict): continue
                events.append({'ts':datetime.fromtimestamp(obj['ts'], timezone.utc).isoformat(), 'id':str(obj['id']), 'action':str(obj['action'])})
            except (ValueError, KeyError, TypeError, OverflowError, OSError): continue
        return events
    except OSError:
        return []

def change_access(peer, action):
    with POLICY_LOCK:
        # Only active allowlist entries are stored. Missing ID is always denied by HBBS.
        rules = {k: True for k,v in policy_read().items() if v is True}
        if action == 'add':
            if not re.fullmatch(r'[A-Za-z0-9._-]{6,100}', peer): return (400, 'ID: 6–100 букв, цифр или знаков . _ -')
            if peer in rules: return (409, 'Такой ID уже в белом списке.')
            rules[peer] = True
        elif action == 'remove':
            if peer not in rules: return (404, 'ID нет в белом списке.')
            del rules[peer]
        else: return (400,'Неизвестное действие.')
        policy_write(rules)
        try:
            with local_db() as db:
                db.execute('INSERT OR IGNORE INTO device(id) VALUES (?)', (peer,))
                event(db, peer, 'ID добавлен вручную' if action == 'add' else 'ID удалён из белого списка')
        except sqlite3.Error as error: logging.warning('Access changed, but audit failed: %s', error)
    return (200, '')

def event(db, peer, message):
    db.execute('INSERT INTO event(ts,id,message) VALUES (?,?,?)', (now(), peer, message))
    db.execute('DELETE FROM event WHERE seq <= (SELECT coalesce(max(seq),0)-2000 FROM event)')

def varint(number):
    data = bytearray()
    while number >= 128:
        data.append((number & 127) | 128)
        number >>= 7
    data.append(number)
    return bytes(data)

def field(number, data):
    return varint(number * 8 + 2) + varint(len(data)) + data

def read_varint(data, i):
    value = 0
    for shift in range(0, 70, 7):
        if i >= len(data): raise ValueError('Неполный protobuf')
        b = data[i]; i += 1
        value |= (b & 127) << shift
        if b < 128: return value, i
    raise ValueError('Некорректный protobuf')

def fields(data):
    i = 0
    while i < len(data):
        key, i = read_varint(data, i)
        wire = key & 7
        if wire == 2:
            length, i = read_varint(data, i)
            end = i + length
            if end > len(data): raise ValueError('Неполное поле')
            yield key >> 3, data[i:end]
            i = end
        elif wire == 0:
            _, i = read_varint(data, i)
        elif wire in (1, 5):
            i += 8 if wire == 1 else 4
            if i > len(data): raise ValueError('Неполное поле')
        else: raise ValueError('Неизвестный тип protobuf')

def frame(data):
    n = len(data)
    width = 1 if n < 64 else 2 if n < 16384 else 3 if n < 4194304 else 4
    return ((n << 2) | (width - 1)).to_bytes(width, 'little') + data

def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part: raise ConnectionError('HBBS закрыл соединение')
        data.extend(part)
    return bytes(data)

def read_frame(sock):
    first = read_exact(sock, 1)
    width = (first[0] & 3) + 1
    n = int.from_bytes(first + read_exact(sock, width - 1), 'little') >> 2
    if n > 1024 * 1024: raise ValueError('Ответ HBBS слишком велик')
    return read_exact(sock, n)

def online_batch(ids):
    # RustDesk OnlineRequest (field 23) -> OnlineResponse (field 24), MSB-first.
    request = field(23, field(1, b'000000000') + b''.join(field(2, i.encode()) for i in ids))
    with socket.create_connection((HBBS_ADDRESS, 21115), timeout=3, source_address=(HBBS_ADDRESS, 0)) as sock:
        sock.settimeout(3)
        sock.sendall(frame(request))
        for _ in range(3):
            for number, body in fields(read_frame(sock)):
                if number == 24:
                    bitmap = next((v for k, v in fields(body) if k == 1), b'')
                    if len(bitmap) < (len(ids)+7)//8: raise ValueError('Неполная карта статусов')
                    return {peer: bool(bitmap[i//8] & (128 >> (i%8))) for i, peer in enumerate(ids)}
    raise ValueError('HBBS не вернул статус')

def peer_rows():
    with closing(sqlite3.connect(RUSTDESK_DB, uri=True, timeout=3)) as db:
        db.execute('PRAGMA query_only=ON')
        rows = db.execute('SELECT id,created_at,info FROM peer ORDER BY created_at DESC').fetchall()
    devices = []
    for peer, created, raw in rows:
        try:
            info = json.loads(raw)
            ip = str(info.get('ip', '')) if isinstance(info, dict) else ''
        except (ValueError, TypeError): ip = ''
        devices.append({'id': str(peer), 'created': str(created or ''), 'ip': ip, 'online': None})
    return devices

def active(unit):
    try:
        return subprocess.run(['systemctl', 'is-active', '--quiet', unit], timeout=3, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired): return None

def server_metrics():
    try:
        uptime = int(float(Path('/proc/uptime').read_text().split()[0]))
        mem = {line.split(':')[0]: int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith(('MemTotal:', 'MemAvailable:'))}
        return {'uptime': uptime, 'load': round(os.getloadavg()[0], 2), 'memory': round(100*(1-mem['MemAvailable']/mem['MemTotal']))}
    except (OSError, ValueError, KeyError, ZeroDivisionError): return {}

def poll():
    global SNAPSHOT
    while True:
        services = {'hbbs': active('rustdesksignal.service'), 'hbbr': active('rustdeskrelay.service')}
        error = None; presence_error = None
        try:
            devices = peer_rows()
            statuses = {}
            with POLICY_LOCK: rules = policy_read()
            devices = [row for row in devices if rules.get(row['id']) is True]
            ids = [row['id'] for row in devices]
            for start in range(0, len(ids), 128):
                try: statuses.update(online_batch(ids[start:start+128]))
                except (OSError, ValueError) as e:
                    presence_error = 'Не удалось получить все онлайн-статусы от HBBS.'
                    logging.warning('Presence: %s', e)
                    break
            with local_db() as db:
                stamp = now()
                for d in devices:
                    peer = d['id']; state = statuses.get(peer); d['online'] = state
                    db.execute('INSERT OR IGNORE INTO device(id) VALUES (?)', (peer,))
                    if state is None: continue
                    observed = 'online' if state else 'offline'
                    old = db.execute('SELECT observed FROM device WHERE id=?', (peer,)).fetchone()[0]
                    if old is not None and old != observed:
                        event(db, peer, 'Появился онлайн' if state else 'Перешёл в офлайн')
                    if state:
                        db.execute('UPDATE device SET observed=?, last_seen=? WHERE id=?', (observed, stamp, peer))
                    else:
                        db.execute('UPDATE device SET observed=? WHERE id=?', (observed, peer))
        except (sqlite3.Error, OSError, ValueError) as e:
            logging.warning('Poll: %s', e)
            error = 'Не удалось прочитать данные устройств.'
            with LOCK: devices = [dict(d, online=None) for d in SNAPSHOT['devices']]
        with LOCK:
            SNAPSHOT = {'devices': devices, 'updated': now(), 'error': error, 'presence_error': presence_error, 'services': services, 'metrics': server_metrics()}
        time.sleep(20)

def api_state():
    with LOCK: data = dict(SNAPSHOT); devices = [dict(d) for d in data['devices']]
    with local_db() as db:
        meta = {r['id']: dict(r) for r in db.execute('SELECT * FROM device')}
        data['events'] = [dict(r) for r in db.execute('SELECT ts,id,message FROM event ORDER BY seq DESC LIMIT 100')]
    for d in devices:
        m = meta.get(d['id'], {})
        for name in ('label', 'team', 'last_seen'): d[name] = m.get(name) or ''
    with POLICY_LOCK: rules = {k:True for k,v in policy_read().items() if v is True}
    devices = [d for d in devices if d['id'] in rules]
    registered = {d['id'] for d in devices}
    for peer in rules:
        if peer not in registered:
            m = meta.get(peer, {})
            devices.append({'id':peer,'ip':'','created':'','online':None,'label':m.get('label') or '', 'team':m.get('team') or '', 'last_seen':m.get('last_seen') or ''})
    for d in devices:
        d['registered'] = d['id'] in registered
    data['devices'] = devices
    data['denials'] = read_denials()
    data['policy_ready'] = True
    return data

class Handler(BaseHTTPRequestHandler):
    server_version = 'RustDeskPanel/1.0'
    def setup(self):
        super().setup(); self.connection.settimeout(10)
    def log_message(self, fmt, *args):
        pass
    def send(self, code, body, content_type='application/json; charset=utf-8', extra=()):
        if not isinstance(body, bytes): body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for k,v in extra: self.send_header(k,v)
        self.end_headers(); self.wfile.write(body)
    def json(self, code, data): self.send(code, json.dumps(data, ensure_ascii=False))
    def authorized(self):
        if not valid_host(self.headers.get('Host', '')):
            self.json(403, {'error': 'Используйте локальный SSH-туннель.'}); return False
        try:
            scheme, encoded = self.headers.get('Authorization', '').split(' ', 1)
            name, password = base64.b64decode(encoded, validate=True).decode('utf-8').split(':', 1)
            good = scheme.lower() == 'basic' and name == 'admin' and hmac.compare_digest(hashlib.sha256(password.encode()).hexdigest(), PASSWORD_HASH)
        except (ValueError, UnicodeError, binascii.Error): good = False
        if not good:
            self.send(401, 'Требуется авторизация.', 'text/plain; charset=utf-8', [('WWW-Authenticate','Basic realm="RustDesk Panel", charset="UTF-8"')]); return False
        return True
    def do_GET(self):
        if not self.authorized(): return
        url = urlsplit(self.path).path
        files = {'/': ('index.html','text/html'), '/app.js': ('app.js','application/javascript'), '/style.css': ('style.css','text/css')}
        try:
            if url == '/api/state': self.json(200, api_state())
            elif url in files:
                name, kind = files[url]; self.send(200, (ROOT/name).read_bytes(), kind+'; charset=utf-8')
            else: self.json(404, {'error':'Страница не найдена.'})
        except (sqlite3.Error, OSError, ValueError): self.json(500, {'error':'Ошибка чтения данных или белого списка.'})
    def do_POST(self):
        if not self.authorized(): return
        if self.path not in ('/api/device','/api/access'): return self.json(404, {'error':'Нет такого действия.'})
        if self.headers.get('Origin') != 'http://'+self.headers.get('Host','').lower() or self.headers.get('X-Panel-Action') != ('access' if self.path=='/api/access' else 'edit') or not self.headers.get('Content-Type','').startswith('application/json'):
            return self.json(403, {'error':'Недопустимый источник запроса.'})
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 8192: raise ValueError()
            obj = json.loads(self.rfile.read(length))
            if self.path == '/api/access':
                peer, action = obj['id'], obj['action']
                if not isinstance(peer,str) or not isinstance(action,str): raise ValueError()
                code,msg = change_access(peer,action)
                return self.json(code,{'ok':True} if code==200 else {'error':msg})
            peer, label, team = (obj[k] for k in ('id','label','team'))
            if not all(isinstance(s,str) for s in (peer,label,team)) or len(peer)>100 or len(label)>120 or len(team)>80: raise ValueError()
            with POLICY_LOCK: known = peer in policy_read()
            with LOCK: known = known or any(d['id']==peer for d in SNAPSHOT['devices'])
            if not known: return self.json(404, {'error':'Устройство не найдено.'})
            with local_db() as db:
                db.execute('INSERT INTO device(id,label,team) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET label=excluded.label,team=excluded.team', (peer,label.strip(),team.strip()))
                event(db, peer, 'Изменены название или группа')
            self.json(200, {'ok':True})
        except (ValueError, KeyError, TypeError): self.json(400, {'error':'Неверные данные.'})
        except (sqlite3.Error, OSError): self.json(500, {'error':'Не удалось сохранить изменения.'})

def main():
    if len(PASSWORD_HASH) != 64 or not HBBS_ADDRESS: raise SystemExit('Panel configuration is missing')
    setup()
    policy_read()  # do not provide controls if access state is unreadable
    threading.Thread(target=poll, daemon=True).start()
    logging.info('Panel listening on 127.0.0.1:8080')
    ThreadingHTTPServer(('127.0.0.1', 8080), Handler).serve_forever()

if __name__ == '__main__': main()
