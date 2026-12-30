#!/usr/bin/env python3
# Local DNS forwarder: UDP/TCP 127.0.0.1:53 -> DNS-over-HTTPS via the HTTP proxy.
import socket, threading, urllib.request, urllib.parse, json, os, ssl, time
def log(*a): print(time.strftime('%H:%M:%S'),*a,flush=True)
cfg=json.load(open(os.environ.get('AGY_PROXY_CONFIG', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sing-box.json'))))
ob=cfg['outbounds'][0]
proxy=f"http://{urllib.parse.quote(ob['username'],safe='')}:{urllib.parse.quote(ob['password'],safe='')}@127.0.0.1:3128"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({'https':proxy}))
def qtype(query):
    try:
        i=12
        while query[i]: i+=query[i]+1
        return int.from_bytes(query[i+1:i+3],'big')
    except Exception: return 0
def qname(query):
    try:
        i=12; parts=[]
        while query[i]: parts.append(query[i+1:i+1+query[i]].decode()); i+=query[i]+1
        return '.'.join(parts)
    except Exception: return '?'
def doh(query):
    t=time.time(); qt=qtype(query)
    try:
        r=_doh(query); log('dns',qname(query),'type',qt,'->',len(r),'bytes',f"{time.time()-t:.2f}s"); return r
    except Exception as e:
        log('dns FAIL',qname(query),'type',qt,repr(e),f"{time.time()-t:.2f}s"); raise
def _doh(query):
    if qtype(query)==28:  # AAAA -> empty NOERROR, force IPv4
        r=bytearray(query); r[2]=0x81; r[3]=0x80; r[6]=0; r[7]=0; r[8]=0; r[9]=0; r[10]=0; r[11]=0
        return bytes(r)
    req=urllib.request.Request('https://dns.google/dns-query',data=query,headers={'Content-Type':'application/dns-message','Accept':'application/dns-message'})
    return opener.open(req,timeout=10).read()
def udp():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',53))
    while True:
        data,addr=s.recvfrom(4096)
        def _u(d=data,a=addr):
            try: s.sendto(doh(d),a)
            except Exception as e: log('dns udp err',repr(e))
        threading.Thread(target=_u,daemon=True).start()
def tcp():
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',53)); s.listen(50)
    while True:
        c,_=s.accept()
        def handle(c=c):
            # glibc/Go may pipeline A+AAAA queries on one TCP connection
            # (resolv.conf use-vc); serve queries until client closes.
            lock=threading.Lock()
            def serve(q):
                try:
                    r=doh(q)
                    with lock: c.sendall(len(r).to_bytes(2,'big')+r)
                except Exception as e: log('dns tcp serve err',repr(e))
            try:
                buf=b''
                while True:
                    while len(buf)<2:
                        chunk=c.recv(4096)
                        if not chunk: raise EOFError
                        buf+=chunk
                    ln=int.from_bytes(buf[:2],'big')
                    while len(buf)<2+ln:
                        chunk=c.recv(4096)
                        if not chunk: raise EOFError
                        buf+=chunk
                    q,buf=buf[2:2+ln],buf[2+ln:]
                    threading.Thread(target=serve,args=(q,),daemon=True).start()
            except Exception: pass
            c.close()
        threading.Thread(target=handle,daemon=True).start()
threading.Thread(target=tcp,daemon=True).start()
udp()
