"""Functional SIP KIE trial. Loopback-only isolated lab; no external SIP peers."""
import argparse,base64,csv,hashlib,hmac,json,queue,secrets,socket,struct,subprocess,threading,time
from pathlib import Path
from statistics import median

p=argparse.ArgumentParser()
p.add_argument("--replicate",type=int,required=True)
p.add_argument("--mode",choices=("baseline","coexistence"),required=True)
p.add_argument("--out",required=True)
a=p.parse_args()
OUT=Path(a.out);OUT.mkdir(parents=True,exist_ok=True)
MASTER=("127.0.0.1",5090)
PROXY=("127.0.0.2",5060)
SLAVE=("127.0.0.3",5091)
KEY=secrets.token_bytes(32)
HDR=struct.Struct("!BHHIIQ")
N=30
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
        except OSError:break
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
            sock.sendto(response(h,value),peer)
        except Exception as exc:errors.append(repr(exc))

def query(sock,n,k,value,expect):
    call=secrets.token_hex(12)+"@lab.invalid"
    branch="z9hG4bK"+secrets.token_hex(10)
    lines=["OPTIONS sip:monitor@127.0.0.3:5091 SIP/2.0",
           "Via: SIP/2.0/UDP 127.0.0.1:5090;branch="+branch,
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
    assert h["via"]==["SIP/2.0/UDP 127.0.0.1:5090;branch="+branch]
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

def run():
    master=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);master.bind(MASTER);master.settimeout(2)
    slave=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);slave.bind(SLAVE);slave.settimeout(.1)
    thread=threading.Thread(target=responder,args=(slave,),daemon=True);thread.start()
    server=client=None
    started=ended=None
    try:
        # Plain OPTIONS is an initial readiness check and not evidence of KIE delivery.
        query(master,0,0,None,"legacy");checks["plain_options_not_kie"]=True
        server,sl=sipp_start("uas",["sipp","-sn","uas","-i",SLAVE[0],"-p","5070","-t","u1","-bind_local",
            "-nostdin","-m",str(N),"-timeout","30s","-trace_stat","-stf","uas.csv","-trace_err"])
        time.sleep(.8)
        if server.poll() is not None:raise RuntimeError("SIPp UAS exited")
        started=time.time_ns()
        client,cl=sipp_start("uac",["sipp","127.0.0.2:5060","-sn","uac","-i",MASTER[0],"-p","5080",
            "-t","u1","-bind_local","-nostdin","-m",str(N),"-r","5","-rp","1000","-d","150","-timeout","25s",
            "-timeout_error","-trace_stat","-stf","uac.csv","-trace_err"])
        if a.mode=="coexistence":
            start=time.monotonic()
            for n in range(1,13):
                time.sleep(max(0,start+.35*(n-1)-time.monotonic()))
                assert client.poll() is None,"KIE not concurrent with SIPp"
                k=secrets.randbits(64);query(master,n,k,encode(1,n,k),"valid")
            checks["concurrent_kie"]=len(rows)==12
        rc=client.wait(timeout=30);ended=time.time_ns()
        assert rc==0,rc
        assert server.wait(timeout=5)==0
        assert stats(OUT/"uac.csv")== (N,0),stats(OUT/"uac.csv")
        assert stats(OUT/"uas.csv")== (N,0),stats(OUT/"uas.csv")
        if a.mode=="coexistence":
            k=secrets.randbits(64)
            query(master,13,k,encode(1,13,k,stamp=int(time.time())-60),"reject")
            checks["stale_request"]=True
            query(master,12,k,encode(1,12,k),"reject");checks["replay_request"]=True
            raw=bytearray(base64.b64decode(encode(1,13,k)));raw[21]^=1
            query(master,13,k,base64.b64encode(raw).decode(),"reject");checks["bad_hmac"]=True
            query(master,13,k,encode(1,13,k),"valid");checks["recovery"]=True
            # Verify wrong response nonce and report tag are rejected locally.
            n,rk,report=decode(encode(2,13,k^1,REPORT),2)
            assert (n,rk,report)!=(13,k,REPORT);checks["wrong_response_nonce_local"]=True
            bad=bytearray(base64.b64decode(encode(2,13,k,REPORT)));bad[-1]^=1
            try:decode(base64.b64encode(bad),2);raise AssertionError("invalid tag accepted")
            except ValueError:checks["bad_response_hmac_local"]=True
        assert not errors,errors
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
    with (OUT/"kie.csv").open("w") as f:
        fields=["cycle","call_id","request_header","response_header","report_bytes","request_sip_bytes","response_sip_bytes","rtt_ms","wall_ns"]
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    r=dict(replicate=a.replicate,mode=a.mode,passed=ok,checks=checks,errors=errors,events=events,
           calls_expected=N,concurrent_kie=sum(started is not None and ended is not None and started<=v["wall_ns"]<=ended for v in rows),
           kie_completed=len(rows),median_kie_ms=median([v["rtt_ms"] for v in rows]) if rows else None,
           start_ns=started,end_ns=ended,report_source="synthetic fixture")
    (OUT/"metrics.json").write_text(json.dumps(r,indent=2));print("SIP_RESULT",json.dumps(r),flush=True)
