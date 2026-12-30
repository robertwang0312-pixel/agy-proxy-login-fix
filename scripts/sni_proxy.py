#!/usr/bin/env python3
# Transparent SNI proxy: peek TLS ClientHello / HTTP Host, CONNECT via bridge proxy.
import socket, threading, json, os, base64, struct, time
def log(*a): print(time.strftime('%H:%M:%S'),*a,flush=True)
cfg=json.load(open(os.environ.get('AGY_PROXY_CONFIG', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sing-box.json'))))
ob=cfg['outbounds'][0]
AUTH=base64.b64encode(f"{ob['username']}:{ob['password']}".encode()).decode()
def parse_sni(data):
    try:
        if data[0]!=0x16: return None
        i=5
        if data[i]!=0x01: return None
        i+=4+2+32
        i+=1+data[i]              # session id
        i+=2+int.from_bytes(data[i:i+2],'big')  # cipher suites
        i+=1+data[i]              # compression
        ext_len=int.from_bytes(data[i:i+2],'big'); i+=2
        end=i+ext_len
        while i<end:
            et=int.from_bytes(data[i:i+2],'big'); el=int.from_bytes(data[i+2:i+4],'big'); i+=4
            if et==0:
                j=i+2
                if data[j]==0:
                    ln=int.from_bytes(data[j+1:j+3],'big')
                    return data[j+3:j+3+ln].decode()
            i+=el
    except Exception: pass
    return None
def handle(c):
    try:
        c.settimeout(15)
        # Read the full first TLS record (Go ClientHellos with PQ key shares
        # exceed one TCP segment; a single MSG_PEEK may see a truncated hello
        # and SNI parsing would fail). Buffer and forward after CONNECT.
        data=b''
        while len(data)<5:
            chunk=c.recv(65536)
            if not chunk: raise IOError('closed before header')
            data+=chunk
        if data[0]==0x16:
            rec_len=int.from_bytes(data[3:5],'big')
            while len(data)<5+rec_len:
                chunk=c.recv(65536)
                if not chunk: break
                data+=chunk
        else:
            while b'\r\n\r\n' not in data and len(data)<65536:
                chunk=c.recv(65536)
                if not chunk: break
                data+=chunk
        host=parse_sni(data); port=443
        log('conn first-record',len(data),'first',data[:1].hex(),'sni',host)
        if not host:
            # plain HTTP
            for line in data.split(b'\r\n'):
                if line.lower().startswith(b'host:'):
                    h=line[5:].strip().decode(); host=h.split(':')[0]
                    port=int(h.split(':')[1]) if ':' in h else 80
                    break
        if not host:
            log('no-host close peekhex',data[:64].hex()); c.close(); return
        up=socket.create_connection(('127.0.0.1',3128),timeout=15)
        up.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: Basic {AUTH}\r\n\r\n".encode())
        resp=b''
        while b'\r\n\r\n' not in resp:
            chunk=up.recv(4096)
            if not chunk: raise IOError('proxy closed')
            resp+=chunk
        log('CONNECT',host,port,resp.split(b'\r\n')[0][:80])
        if b' 200 ' not in resp.split(b'\r\n')[0]:
            c.close(); up.close(); return
        c.settimeout(None); up.settimeout(None)
        up.sendall(data)
        def pipe(a,b,label=''):
            n=0
            try:
                while True:
                    d=a.recv(65536)
                    if not d: break
                    n+=len(d); b.sendall(d)
            except Exception as e: log('pipe',label,host,'err',repr(e),'bytes',n)
            log('pipe',label,host,'done bytes',n)
            try: b.shutdown(socket.SHUT_WR)
            except Exception: pass
        threading.Thread(target=pipe,args=(c,up,'up'),daemon=True).start()
        pipe(up,c,'down')
    except Exception as e:
        log('handle err',repr(e))
    finally:
        try: c.close()
        except Exception: pass
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('127.0.0.1',3129)); s.listen(100)
while True:
    c,_=s.accept()
    threading.Thread(target=handle,args=(c,),daemon=True).start()
