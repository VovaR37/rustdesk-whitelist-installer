#!/usr/bin/env python3
"""Linux CI smoke test against the compiled modified hbbs. All IDs are fictional."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

def varint(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127)|128); n >>= 7
    out.append(n)
    return bytes(out)

def field(n, b): return varint(n*8+2)+varint(len(b))+b
def integer(n, v): return varint(n*8)+varint(v)

def vi(b,i):
    val=0
    for sh in range(0,70,7):
        x=b[i]; i+=1; val|=(x&127)<<sh
        if x<128:return val,i
    raise ValueError('bad varint')

def fields(b):
    i=0
    while i<len(b):
        key,i=vi(b,i); kind=key&7
        if kind==2:
            n,i=vi(b,i); value=b[i:i+n]; i+=n
        elif kind==0: value,i=vi(b,i)
        elif kind in (1,5): n=8 if kind==1 else 4; value=b[i:i+n]; i+=n
        else: raise ValueError('bad field')
        yield key>>3,value

def frame(b):
    n=len(b); w=1 if n<64 else 2 if n<16384 else 3
    return ((n<<2)|(w-1)).to_bytes(w,'little')+b

def exact(s,n):
    r=b''
    while len(r)<n:
        c=s.recv(n-len(r))
        if not c:raise EOFError('closed')
        r+=c
    return r

def rx(s):
    start=exact(s,1); width=(start[0]&3)+1
    return exact(s,int.from_bytes(start+exact(s,width-1),'little')>>2)

def main(binary):
    binary=Path(binary).resolve()
    with tempfile.TemporaryDirectory() as d:
        wd=Path(d); access=wd/'access.json'; denied=wd/'denied.log'; denied.touch()
        good='111111111'; blocked='222222222'; unknown='333333333'
        def rules(value):
            t=wd/'access.tmp'; t.write_text(json.dumps(value)); t.replace(access)
        rules({good:True})
        env=dict(os.environ,RD_PANEL_ACCESS_FILE=str(access),RD_PANEL_DENIED_LOG=str(denied),DB_URL=str(wd/'db_v2.sqlite3'))
        env.pop('TEST_HBBS',None)
        port=39016
        with (wd/'hbbs.log').open('wb') as log:
            started=time.monotonic()
            p=subprocess.Popen([str(binary),'-p',str(port)],cwd=wd,env=env,stdout=log,stderr=subprocess.STDOUT)
            try:
                for _ in range(100):
                    if p.poll() is not None: raise RuntimeError('hbbs exited during startup')
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.2):break
                    except OSError: time.sleep(.15)
                else: raise RuntimeError('hbbs did not start')
                # UDP heartbeat and key registration, from a persistent socket.
                udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); udp.settimeout(1)
                def datagram(data, expect=True):
                    udp.sendto(data,('127.0.0.1',port))
                    try: reply=udp.recv(65535)
                    except socket.timeout:
                        if expect: raise
                        return None
                    assert expect, 'Denied heartbeat unexpectedly got a reply'
                    return dict(fields(reply))
                def heartbeat(id,expect=True): return datagram(field(6,field(1,id.encode())),expect)
                def register(id):
                    payload=field(1,id.encode())+field(2,id.encode())+field(3,bytes(range(32)))
                    response=datagram(field(15,payload))
                    assert 16 in response, 'Missing RegisterPkResponse'
                    return dict(fields(response[16])).get(1,0)
                assert 7 in heartbeat(good)
                assert register(good)==0, 'Allowed ID must register'
                heartbeat(blocked,False); heartbeat(unknown,False)
                assert register(blocked)!=0 and register(unknown)!=0
                # Read registration result without accessing private key data.
                with sqlite3.connect(wd/'db_v2.sqlite3') as db:
                    ids={r[0] for r in db.execute('SELECT id FROM peer')}
                assert ids=={good}, ids
                # External-status protocol must use a non-loopback local IP, not the hbbs console.
                local=os.environ.get('RD_SMOKE_LOCAL') or subprocess.check_output(['hostname','-I'],text=True).split()[0]
                def online():
                    with socket.create_connection((local,port-1),timeout=3,source_address=(local,0)) as s:
                        s.sendall(frame(field(23,field(1,b'ci-test')+field(2,good.encode())+field(2,blocked.encode())+field(2,unknown.encode()))))
                        return dict(fields(dict(fields(rx(s)))[24]))[1][0]
                key=(wd/'id_ed25519.pub').read_text().strip().encode()
                def denied_target(id):
                    with socket.create_connection(('127.0.0.1',port),timeout=3) as s:
                        s.sendall(frame(field(8,field(1,id.encode())+field(3,key))))
                        reply=dict(fields(dict(fields(rx(s)))[11]))
                        assert not reply.get(1) and reply.get(3,0)==0, 'Expected ID_NOT_EXIST'
                denied_target(unknown)
                assert online()&0xe0==0x80
                # Deleting a registered ID from the whitelist denies it after cache refresh.
                rules({}); time.sleep(1.3)
                heartbeat(good,False); assert online()&0xe0==0
                denied_target(good)
                with socket.create_connection(('127.0.0.1',port),timeout=3) as s:
                    s.sendall(frame(field(18,field(1,good.encode())+field(2,b'ci-relay'))))
                    assert not s.recv(1), 'Denied relay request must close without forwarding'
                rules({good:True,unknown:True}); time.sleep(1.3)
                assert register(unknown)==0, 'Manual approval must permit registration'
                assert online()&0x20
                access.write_text('broken json'); time.sleep(1.3)
                assert online()&0xe0==0, 'Invalid policy must fail closed'
                time.sleep(max(0,14-(time.monotonic()-started)))
                assert p.poll() is None, 'Self-test must not crash due to whitelist'
                assert 'register' in denied.read_text(), 'Denial audit missing'
                print('PASS: allowed/blocked/unknown registration, live updates, presence, fail-closed and audit')
            finally:
                p.terminate()
                try:p.wait(5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
                print((wd/'hbbs.log').read_text(errors='replace')[-6000:])

def smoke_relay(binary):
    binary=Path(binary).resolve()
    with tempfile.TemporaryDirectory() as d:
        wd=Path(d)
        with (wd/'relay.log').open('wb') as log:
            p=subprocess.Popen([str(binary),'-p','39017','-k','_'],cwd=wd,stdout=log,stderr=subprocess.STDOUT)
            try:
                for port in (39017,39019):
                    for _ in range(100):
                        if p.poll() is not None: raise RuntimeError('hbbr exited during startup')
                        try:
                            with socket.create_connection(('127.0.0.1',port),timeout=.2):break
                        except OSError: time.sleep(.15)
                    else: raise RuntimeError(f'hbbr port {port} did not start')
                assert (wd/'id_ed25519').is_file(), 'Relay key missing'
                print('PASS: relay TCP and websocket listeners started')
            finally:
                p.terminate()
                try:p.wait(5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
                print((wd/'relay.log').read_text(errors='replace')[-2500:])

if __name__=='__main__':
    main(sys.argv[1])
    if len(sys.argv)>2: smoke_relay(sys.argv[2])
