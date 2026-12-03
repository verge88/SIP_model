"""Paired SIP load study using the proven isolated pilot stack."""
import argparse,base64,csv,hashlib,hmac,json,queue,secrets,socket,struct,subprocess,threading,time
from pathlib import Path
from statistics import median

p=argparse.ArgumentParser()
p.add_argument("--replicate",type=int,required=True)
p.add_argument("--mode",choices=("baseline","coexistence"),required=True)
p.add_argument("--out",required=True)
p.add_argument("--rate",type=int,choices=(20,50,100),required=True)
p.add_argument("--transport",choices=("udp","tcp"),required=True)
p.add_argument("--scenario",choices=("clean","delay10","delay40","jitter20","loss05","loss2"),required=True)
a=p.parse_args()
OUT=Path(a.out);OUT.mkdir(parents=True,exist_ok=True)
MASTER=("127.0.0.1",5090)
PROXY=("127.0.0.2",5060)
SLAVE=("127.0.0.3",5091)
KEY=secrets.token_bytes(32)
HDR=struct.Struct("!BHHIIQ")
DURATION=128
DEADLINE_MS=2000
DRAIN_S=6
NETEM={"clean":["delay","0ms"],"delay10":["delay","10ms"],"delay40":["delay","40ms"],"jitter20":["delay","20ms","5ms","distribution","normal"],"loss05":["loss","0.5%"],"loss2":["loss","2%"]}
SIPP_TRANSPORT='t1' if a.transport=='tcp' else 'u1'
VIA_TRANSPORT=a.transport.upper()
KIE_RATE=5
N=DURATION*a.rate
KIE_N=DURATION*KIE_RATE
rows=[];checks={};errors=[];events=[]
stop=threading.Event()
seen=0
# Deliberately synthetic report: first stage tests carrier and integrity, not telemetry accuracy.
REPORT=bytes(range(128))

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
                    events.append({"kind":"rejected_request","reason":str(exc),"call_id":one(h,"call-id")})
                    sock.sendto(response(h,code=400),peer)
                    continue
            sock.sendto(response(h,value),peer)
        except Exception as exc:errors.append(repr(exc))

def query(sock,n,k,value,expect):
    call=secrets.token_hex(12)+"@lab.invalid"
    branch="z9hG4bK"+secrets.token_hex(10)
    lines=["OPTIONS sip:monitor@127.0.0.3:5091 SIP/2.0",
           f"Via: SIP/2.0/{VIA_TRANSPORT} 127.0.0.1:5090;branch="+branch,
           "Max-Forwards: 70","From: <sip:master@lab.invalid>;tag=lab-master",
           "To: <sip:monitor@lab.invalid>","Call-ID: "+call,"CSeq: 1 OPTIONS",
           "Contact: <sip:master@127.0.0.1:5090>"]
    if value is not None:lines+=["X-CU-Request: "+value]
    raw=("\r\n".join(lines+["Content-Length: 0","",""])).encode("ascii")
    t0=time.monotonic_ns();wall=time.time_ns()
    sock.sendto(raw,PROXY)
    data,peer=sock.recvfrom(65535)
    rtt=(time.monotonic_ns()-t0)/1e6
    assert peer==PROXY,peer
    start,h=parse(data)
    assert one(h,"call-id")==call and one(h,"cseq")=="1 OPTIONS"
    assert h["via"]==[f"SIP/2.0/{VIA_TRANSPORT} 127.0.0.1:5090;branch="+branch]
    code=int(start.split()[1]);answer=h.get("x-cu-response",[])
    accepted=False
    if code==200 and len(answer)==1:
        rn,rk,report=decode(answer[0],2)
        accepted=(rn,rk,report)==(n,k,REPORT)
    if expect=="valid":
        assert accepted
        rows.append(dict(cycle=n,call_id=call,request_header=value,response_header=answer[0],
                         report_bytes=len(REPORT),request_sip_bytes=len(raw),response_sip_bytes=len(data),
                         rtt_ms=rtt,wall_ns=wall))
    elif expect=="legacy":assert code==200 and not answer and not accepted
    elif expect=="reject":assert code==400 and not answer and not accepted
    return accepted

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

def make_request(n,k,probe=False):
    call=secrets.token_hex(12)+"@lab.invalid"
    branch="z9hG4bK"+secrets.token_hex(10)
    via=f"SIP/2.0/{VIA_TRANSPORT} 127.0.0.1:5090;branch="+branch
    value=None if probe else encode(1,n,k)
    lines=["OPTIONS sip:monitor@127.0.0.3:5091 SIP/2.0","Via: "+via,
           "Max-Forwards: 70","From: <sip:master@lab.invalid>;tag=lab-master",
           "To: <sip:monitor@lab.invalid>","Call-ID: "+call,"CSeq: 1 OPTIONS",
           "Contact: <sip:master@127.0.0.1:5090>"]
    if value is not None:lines+=["X-CU-Request: "+value]
    lines+=["Content-Length: 0","",""]
    return call,via,value,"\r\n".join(lines).encode("ascii")

all_kie=[];all_probe=[]
call_stats={}
acquisition_start_ns=None
def load_kie(master,t0):
    # Independent absolute send deadlines; receipt never gates the next send.
    global acquisition_start_ns
    acquisition_start_ns=time.time_ns()
    pending={};n=0;master.setblocking(False)
    import select
    horizon=t0+(DURATION+DRAIN_S)*1000000000
    while n<2*KIE_N or (pending and time.monotonic_ns()<horizon):
        now=time.monotonic_ns()
        while n<2*KIE_N and now>=t0+n*1000000000//(2*KIE_RATE):
            due=t0+n*1000000000//(2*KIE_RATE)
            probe=bool(n%2);cycle=n//2+1;n+=1;k=secrets.randbits(64);call,via,value,raw=make_request(cycle,k,probe)
            sent=time.monotonic_ns();wall=time.time_ns()
            item=dict(cycle=cycle,call_id=call,request_header=value or "",response_header="",probe=probe,
                      report_bytes=0 if probe else len(REPORT),request_sip_bytes=len(raw),response_sip_bytes=0,
                      rtt_ms=None,wall_ns=wall,scheduled_ns=due,sent_ns=sent,
                      schedule_lag_ms=(sent-due)/1e6,outcome="pending")
            (all_probe if probe else all_kie).append(item)
            try:
                master.sendto(raw,PROXY)
                pending[call]=(item,k,via)
            except OSError as exc:
                item["outcome"]="send_error";errors.append(repr(exc))
            now=time.monotonic_ns()
        readable,_,_=select.select([master],[],[],.002)
        if readable or (isinstance(master,StreamSocket) and master.buf):
            while True:
                try:data,peer=master.recvfrom(65535)
                except BlockingIOError:break
                received=time.monotonic_ns()
                try:
                    start,h=parse(data);call=one(h,"call-id")
                    if call not in pending:raise ValueError("unsolicited or late response")
                    item,k,via=pending.pop(call)
                    item["response_sip_bytes"]=len(data)
                    item["rtt_ms"]=(received-item["sent_ns"])/1e6
                    assert peer==PROXY and one(h,"cseq")=="1 OPTIONS" and h["via"]==[via]
                    code=int(start.split()[1])
                    if code==400:
                        assert not h.get("x-cu-response")
                        item["outcome"]="rejected";continue
                    assert code==200
                    if item["probe"]:
                        assert not h.get("x-cu-response"),"plain OPTIONS returned KIE"
                    else:
                        value=one(h,"x-cu-response")
                        assert decode(value,2)==(item["cycle"],k,REPORT)
                        item["response_header"]=value
                    item["outcome"]="on_time" if item["rtt_ms"]<=2000 else "late"
                    if not item["probe"]:rows.append(item.copy())
                except Exception as exc:errors.append(repr(exc))
    for item,k,via in pending.values():item["outcome"]="timeout"
    master.settimeout(2)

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

def run():
    if a.transport=="tcp":
        slave=StreamListener()
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        sock.bind(MASTER);sock.settimeout(2);sock.connect(PROXY)
        master=StreamSocket(sock)
    else:
        master=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);master.bind(MASTER);master.settimeout(2)
        slave=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);slave.bind(SLAVE);slave.settimeout(.1)
    thread=threading.Thread(target=responder,args=(slave,),daemon=True);thread.start()
    server=client=None
    started=ended=None
    try:
        query(master,0,0,None,"legacy");checks["plain_options_not_kie"]=True
        server,sl=sipp_start("uas",["sipp","-sn","uas","-i",SLAVE[0],"-p","5070","-t",SIPP_TRANSPORT,"-bind_local",
            "-nostdin","-m",str(N),"-recv_timeout","5000","-timeout","149s","-trace_stat","-stf","uas.csv","-trace_err"])
        time.sleep(.8)
        if server.poll() is not None:raise RuntimeError("SIPp UAS exited")
        subprocess.run(["tc","qdisc","replace","dev","lo","root","netem","limit","20000",*NETEM[a.scenario]],check=True)
        with (OUT/"netem-before.json").open("w") as log:
            subprocess.run(["tc","-j","-s","qdisc","show","dev","lo"],stdout=log,check=True)
        started=time.time_ns()
        client,cl=sipp_start("uac",["sipp","127.0.0.2:5060","-sn","uac","-i",MASTER[0],"-p","5080",
            "-t",SIPP_TRANSPORT,"-bind_local","-nostdin","-m",str(N),"-r",str(a.rate),"-rp","1000","-d","150",
            "-recv_timeout","5000","-timeout","145s","-trace_stat","-stf","uac.csv","-trace_err"])
        if a.mode=="coexistence":load_kie(master,time.monotonic_ns())
        rc=client.wait(timeout=155);ended=time.time_ns()
        sr=server.wait(timeout=20)
        uac=stats(OUT/"uac.csv");uas=stats(OUT/"uas.csv")
        call_stats.update(uac_success=uac[0],uac_failed=uac[1],uas_success=uas[0],uas_failed=uas[1],
                          uac_exit=rc,uas_exit=sr)
        # SIPp 0: all successful; 1: at least one failed; 99: no calls processed.
        # Fail only for setup/internal errors or missing accounting; network
        # degradation is an experimental outcome, not a harness failure.
        assert rc in (0,1,99) and sr in (0,1,99),call_stats
        assert 0<uac[0]+uac[1]<=N and 0<=uas[0]+uas[1]<=N,call_stats
        if a.mode=="coexistence":
            assert len(all_kie)==len(all_probe)==KIE_N
            assert all(v["outcome"] in ("on_time","late","timeout","rejected") for v in all_kie+all_probe)
        if a.scenario=="clean":
            assert rc==sr==0 and uac==uas==(N,0),call_stats
            assert len(rows)==KIE_N and all(v["outcome"]=="on_time" for v in all_kie+all_probe)
        assert not errors,errors
        with (OUT/"netem-after.json").open("w") as log:
            subprocess.run(["tc","-j","-s","qdisc","show","dev","lo"],stdout=log,check=True)
        return started,ended
    finally:
        for proc in (client,server):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        stop.set();thread.join(timeout=1);master.close();slave.close()

ok=False;started=ended=None
try:
    started,ended=run();ok=True
finally:
    fields=["cycle","call_id","request_header","response_header","probe","report_bytes","request_sip_bytes",
            "response_sip_bytes","rtt_ms","wall_ns","scheduled_ns","sent_ns","schedule_lag_ms","outcome"]
    for filename,records in (("kie.csv",rows),("kie_attempts.csv",all_kie),("probe_attempts.csv",all_probe)):
        with (OUT/filename).open("w") as f:
            w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(records)
    times=[v["rtt_ms"] for v in rows if v["outcome"]=="on_time"]
    span=(all_kie[-1]["sent_ns"]-all_kie[0]["sent_ns"])/1e9 if len(all_kie)>1 else None
    r=dict(replicate=a.replicate,rate=a.rate,mode=a.mode,transport=a.transport,scenario=a.scenario,passed=ok,checks=checks,errors=errors,events=events,
           calls_expected=N,kie_expected=KIE_N if a.mode=="coexistence" else 0,
           kie_attempted=len(all_kie),kie_completed=len(times),
           duration_s=DURATION,acquisition_start_ns=acquisition_start_ns,probe_attempted=len(all_probe),
           probe_on_time=sum(v["outcome"]=="on_time" for v in all_probe),
           kie_late=sum(v["outcome"]=="late" for v in all_kie),kie_timeout=sum(v["outcome"]=="timeout" for v in all_kie),
           kie_rejected=sum(v["outcome"]=="rejected" for v in all_kie),
           rejection_count=len(events),
           kie_actual_rate=(len(all_kie)-1)/span if span else None,
           kie_schedule_p95_ms=quantile([v["schedule_lag_ms"] for v in all_kie],.95),
           kie_schedule_max_ms=max([v["schedule_lag_ms"] for v in all_kie],default=None),
           median_kie_ms=median(times) if times else None,p95_kie_ms=quantile(times,.95),p99_kie_ms=quantile(times,.99),
           start_ns=started,end_ns=ended,report_source="synthetic fixture",**call_stats)
    if (OUT/"netem-after.json").exists():
        q=json.loads((OUT/"netem-after.json").read_text())
        r["netem_drops"]=sum(x.get("drops",0) for x in q if x.get("kind")=="netem")
    (OUT/"metrics.json").write_text(json.dumps(r,indent=2));print("SIP_LOAD_RESULT",json.dumps(r),flush=True)
