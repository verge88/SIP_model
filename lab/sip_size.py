"""Paired SIP load study using the proven isolated pilot stack."""
import argparse,base64,csv,hashlib,hmac,json,queue,secrets,socket,struct,subprocess,threading,time
from pathlib import Path
from statistics import median

p=argparse.ArgumentParser()
p.add_argument("--replicate",type=int,required=True)
p.add_argument("--out",required=True)
p.add_argument("--size",type=int,choices=(128,256,512,768,1024,2048,4096,8192,16384,32768),required=True)
p.add_argument("--transport",choices=("udp","tcp"),required=True)
a=p.parse_args()
OUT=Path(a.out);OUT.mkdir(parents=True,exist_ok=True)
MASTER=("127.0.0.1",5090)
PROXY=("127.0.0.2",5060)
SLAVE=("127.0.0.3",5091)
KEY=secrets.token_bytes(32)
HDR=struct.Struct("!BHHIIQ")
DURATION=20
SIPP_TRANSPORT='t1' if a.transport=='tcp' else 'u1'
VIA_TRANSPORT=a.transport.upper()
KIE_RATE=20
N=20
KIE_N=DURATION*KIE_RATE
rows=[];checks={};errors=[];events=[]
stop=threading.Event()
seen=0
# Deliberately synthetic report: first stage tests carrier and integrity, not telemetry accuracy.
REPORT=secrets.token_bytes(a.size)

def encode(kind,cycle,nonce,report=b"",stamp=None):
    hdr=HDR.pack(0x10|kind,1,2,cycle,int(time.time()) if stamp is None else stamp,nonce)
    return base64.b64encode(hdr+hmac.digest(KEY,hdr+hashlib.sha256(report).digest(),"sha256")+report).decode("ascii")

def decode(value,kind):
    raw=base64.b64decode(value,validate=True)
    if len(raw)<53:raise ValueError("short")
    hdr,tag,report=raw[:21],raw[21:53],raw[53:]
    if not hmac.compare_digest(tag,hmac.digest(KEY,hdr+hashlib.sha256(report).digest(),"sha256")):
        raise ValueError("HMAC")
    typ,m,s,n,t,k=HDR.unpack(hdr)
    if (typ,m,s)!=(0x10|kind,1,2):raise ValueError("identity")
    if abs(int(time.time())-t)>10:raise ValueError("freshness")
    return n,k,report

def parse(raw):
    head,sep,body=raw.partition(b"\r\n\r\n")
    if not sep:raise ValueError("SIP separator")
    lines=head.decode("ascii").split("\r\n")
    fields={}
    for line in lines[1:]:
        k,v=line.split(":",1)
        fields.setdefault(k.lower(),[]).append(v.strip())
    if int(fields["content-length"][0])!=len(body):raise ValueError("SIP body length")
    return lines[0],fields

def one(h,k):
    v=h[k.lower()]
    if len(v)!=1:raise ValueError("duplicate "+k)
    return v[0]

def response(headers,value=None,code=200):
    to=one(headers,"to")
    if ";tag=" not in to:to+=";tag=lab-uas"
    lines=[f"SIP/2.0 {code} "+("OK" if code==200 else "Bad Request")]
    lines+=["Via: "+v for v in headers["via"]]
    lines+=["From: "+one(headers,"from"),"To: "+to,"Call-ID: "+one(headers,"call-id"),
            "CSeq: "+one(headers,"cseq")]
    if value is not None:lines+=["X-CU-Response: "+value]
    return ("\r\n".join(lines+["Content-Length: 0","",""])).encode("ascii")

def responder(sock):
    global seen
    while not stop.is_set():
        try:raw,peer=sock.recvfrom(65535)
        except socket.timeout:continue
        except OSError as exc:
            if not stop.is_set():errors.append(repr(exc))
            break
        except Exception as exc:
            errors.append(repr(exc));break
        try:
            if peer!=PROXY:raise ValueError("unexpected source")
            start,h=parse(raw)
            if not start.startswith("OPTIONS ") or not one(h,"cseq").endswith(" OPTIONS"):
                raise ValueError("method")
            cu=h.get("x-cu-request",[])
            value=None
            if cu:
                try:
                    n,k,report=decode(one(h,"x-cu-request"),1)
                    if report or n<=seen:raise ValueError("replay or report")
                    seen=n
                    value=encode(2,n,k,REPORT)
                except (ValueError,TypeError) as exc:
                    events.append({"kind":"rejected_request","reason":str(exc)})
                    sock.sendto(response(h,code=400),peer)
                    continue
            answer=response(h,value)
            events.append({"kind":"response_prepared","call_id":one(h,"call-id"),"response_header":value,"response_sip_bytes":len(answer)})
            sock.sendto(answer,peer)
        except Exception as exc:errors.append(repr(exc))

def sipp_start(role,cmd):
    log=open(OUT/f"{role}.log","w")
    proc=subprocess.Popen(cmd,cwd=OUT,stdout=log,stderr=subprocess.STDOUT)
    return proc,log

def stats(path):
    with path.open() as f:
        lines=list(csv.DictReader(f,delimiter=";"))
    if not lines:raise ValueError("no SIPp statistics")
    last=lines[-1]
    return int(last["SuccessfulCall(C)"]),int(last["FailedCall(C)"])

def quantile(values,p):
    if not values:return None
    v=sorted(values)
    import math
    return v[max(0,math.ceil(p*len(v))-1)]

def make_request(n,k):
    call=secrets.token_hex(12)+"@lab.invalid"
    branch="z9hG4bK"+secrets.token_hex(10)
    via=f"SIP/2.0/{VIA_TRANSPORT} 127.0.0.1:5090;branch="+branch
    value=encode(1,n,k)
    lines=["OPTIONS sip:monitor@127.0.0.3:5091 SIP/2.0","Via: "+via,
           "Max-Forwards: 70","From: <sip:master@lab.invalid>;tag=lab-master",
           "To: <sip:monitor@lab.invalid>","Call-ID: "+call,"CSeq: 1 OPTIONS",
           "Contact: <sip:master@127.0.0.1:5090>","X-CU-Request: "+value,
           "Content-Length: 0","",""]
    return call,via,value,"\r\n".join(lines).encode("ascii")

class StreamSocket:
    """One persistent lab TCP connection, with SIP Content-Length framing."""
    def __init__(self, sock):
        self.sock=sock
        self.buf=bytearray()
    def fileno(self):return self.sock.fileno()
    def setblocking(self,flag):self.sock.setblocking(flag)
    def settimeout(self,t):self.sock.settimeout(t)
    def close(self):self.sock.close()
    def sendto(self,data,peer):
        assert peer==PROXY
        self.sock.sendall(data)
    def recvfrom(self,limit):
        import re
        while True:
            while self.buf.startswith(b"\r\n"):del self.buf[:2]
            end=self.buf.find(b"\r\n\r\n")
            if end>=0:
                header=bytes(self.buf[:end])
                lengths=re.findall(rb"(?im)^(?:Content-Length|l):[ \t]*(\d+)\r?$",header)
                if len(lengths)!=1:raise ValueError("invalid TCP SIP Content-Length")
                size=end+4+int(lengths[0])
                if size>65535:raise ValueError("oversized TCP message")
                if len(self.buf)>=size:
                    raw=bytes(self.buf[:size]);del self.buf[:size]
                    return raw,PROXY
            data=self.sock.recv(65535)
            if not data:raise OSError("TCP peer closed")
            self.buf.extend(data)
            if len(self.buf)>262144:raise ValueError("TCP receive buffer limit")

class StreamListener:
    def __init__(self):
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.listener.bind(SLAVE);self.listener.listen(4);self.listener.settimeout(.1)
        self.active=None
    def recvfrom(self,limit):
        if self.active is None:
            conn,peer=self.listener.accept()
            if peer[0]!=PROXY[0]:conn.close();raise ValueError(f"unexpected TCP peer {peer!r}; expected {PROXY[0]}")
            conn.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1);conn.settimeout(.1)
            self.active=StreamSocket(conn)
        return self.active.recvfrom(limit)
    def sendto(self,data,peer):self.active.sendto(data,peer)
    def close(self):
        if self.active:self.active.close()
        self.listener.close()


attempts=[];call_stats={}
def run():
    if a.transport=="tcp":
        slave=StreamListener()
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        sock.bind(MASTER);sock.settimeout(1);sock.connect(PROXY)
        master=StreamSocket(sock)
    else:
        master=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);master.bind(MASTER);master.settimeout(1)
        slave=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);slave.bind(SLAVE);slave.settimeout(.1)
    thread=threading.Thread(target=responder,args=(slave,),daemon=True);thread.start()
    server=client=None
    try:
        # Fixed report size, fresh cycle and nonce per transaction.
        for n in range(1,6):
            nonce=secrets.randbits(64);call,via,value,raw=make_request(n,nonce)
            item=dict(cycle=n,call_id=call,request_header=value,response_header="",
                      report_bytes=a.size,base64_bytes=4*((53+a.size+2)//3),
                      request_sip_bytes=len(raw),response_sip_bytes=None,rtt_ms=None,outcome="pending")
            attempts.append(item);t0=time.monotonic_ns()
            try:
                master.sendto(raw,PROXY)
                limit=time.monotonic()+1
                while time.monotonic()<limit:
                    master.settimeout(max(.001,limit-time.monotonic()))
                    data,peer=master.recvfrom(65535)
                    start,h=parse(data)
                    if one(h,"call-id")!=call:continue
                    item["response_sip_bytes"]=len(data)
                    item["rtt_ms"]=(time.monotonic_ns()-t0)/1e6
                    assert peer==PROXY and one(h,"cseq")=="1 OPTIONS" and h["via"]==[via]
                    code=int(start.split()[1]);item["sip_status"]=code
                    if code!=200:item["outcome"]="sip_rejected";break
                    answer=one(h,"x-cu-response")
                    item["response_header"]=answer
                    assert decode(answer,2)==(n,nonce,REPORT)
                    item["outcome"]="verified";break
                if item["outcome"]=="pending":item["outcome"]="timeout"
            except socket.timeout:item["outcome"]="timeout"
            except OSError as exc:item["outcome"]="transport_error";item["detail"]=repr(exc)
            except Exception as exc:item["outcome"]="integrity_error";item["detail"]=repr(exc)
        # A separate SIPp connection verifies proxy availability after size probes.
        server,sl=sipp_start("uas",["sipp","-sn","uas","-i",SLAVE[0],"-p","5070","-t",SIPP_TRANSPORT,"-bind_local",
            "-nostdin","-m",str(N),"-timeout","15s","-trace_stat","-stf","uas.csv","-trace_err"])
        time.sleep(.8);assert server.poll() is None
        client,cl=sipp_start("uac",["sipp","127.0.0.2:5060","-sn","uac","-i",MASTER[0],"-p","5080",
            "-t",SIPP_TRANSPORT,"-bind_local","-nostdin","-m",str(N),"-r","20","-rp","1000","-d","150",
            "-timeout","12s","-timeout_error","-trace_stat","-stf","uac.csv","-trace_err"])
        rc=client.wait(timeout=15);sr=server.wait(timeout=5)
        uac=stats(OUT/"uac.csv");uas=stats(OUT/"uas.csv")
        call_stats.update(uac_success=uac[0],uas_success=uas[0],uac_failed=uac[1],uas_failed=uas[1])
        assert rc==sr==0 and uac==uas==(N,0),call_stats
        assert len(attempts)==5
        assert not any(x["outcome"]=="integrity_error" for x in attempts),attempts
        if a.size==128:assert all(x["outcome"]=="verified" for x in attempts),attempts
    finally:
        for proc in (client,server):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=2)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        stop.set();thread.join(timeout=1);master.close();slave.close()
ok=False
try:
    run();ok=True
finally:
    (OUT/"attempts.json").write_text(json.dumps(attempts,indent=2))
    (OUT/"agent_events.json").write_text(json.dumps(events,indent=2))
    verified=[x for x in attempts if x["outcome"]=="verified"]
    prepared=[x for x in events if x["kind"]=="response_prepared"]
    m=dict(replicate=a.replicate,transport=a.transport,size=a.size,passed=ok,calls_expected=N,
           attempted=len(attempts),verified=len(verified),timeouts=sum(x["outcome"]=="timeout" for x in attempts),
           transport_errors=sum(x["outcome"]=="transport_error" for x in attempts),
           sip_rejected=sum(x["outcome"]=="sip_rejected" for x in attempts),
           integrity_errors=sum(x["outcome"]=="integrity_error" for x in attempts),
           base64_bytes=4*((53+a.size+2)//3),
           prepared_response_bytes=median([x["response_sip_bytes"] for x in prepared]) if prepared else None,
           received_response_bytes=median([x["response_sip_bytes"] for x in verified]) if verified else None,
           median_rtt_ms=median([x["rtt_ms"] for x in verified]) if verified else None,
           p95_rtt_ms=quantile([x["rtt_ms"] for x in verified],.95),
           responder_errors=errors,**call_stats)
    (OUT/"metrics.json").write_text(json.dumps(m,indent=2));print("SIZE_RESULT",json.dumps(m),flush=True)
