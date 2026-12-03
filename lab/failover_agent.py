"""Isolated SIP KIE lease agents. Each actor runs in its own process."""
import argparse,base64,hashlib,hmac,json,os,secrets,socket,struct,time
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--role",choices=("slave","primary","reserve"),required=True)
p.add_argument("--keys",required=True)
p.add_argument("--out",required=True)
p.add_argument("--start",type=int,required=True)
p.add_argument("--end",type=int,required=True)
a=p.parse_args()
out=Path(a.out)
keys={int(k):bytes.fromhex(v) for k,v in json.loads(Path(a.keys).read_text()).items()}
PROXY=("127.0.0.2",5060)
SLAVE=("127.0.0.3",5091)
MASTER={1:("127.0.0.1",5090),3:("127.0.0.4",5092)}
HDR=struct.Struct("!BHHIIQ")
LEASE=1_000_000_000
POLL=200_000_000
REPORT=b"LAB-REPORT"
log=open(out/(a.role+".jsonl"),"a",buffering=1)
def event(kind,**kw):
    d=dict(event=kind,ns=time.monotonic_ns(),wall_ns=time.time_ns(),**kw)
    log.write(json.dumps(d)+"\n")
def encode(kind,mid,n,nonce,payload=b""):
    hdr=HDR.pack(kind,mid,2,n,int(time.time()),nonce)
    return base64.b64encode(hdr+hmac.digest(keys[mid],hdr+hashlib.sha256(payload).digest(),"sha256")+payload).decode()
def decode(value):
    raw=base64.b64decode(value,validate=True)
    if len(raw)<53:raise ValueError("short")
    hdr,tag,body=raw[:21],raw[21:53],raw[53:]
    kind,mid,sid,n,stamp,nonce=HDR.unpack(hdr)
    if mid not in keys or sid!=2:raise ValueError("identity")
    if not hmac.compare_digest(tag,hmac.digest(keys[mid],hdr+hashlib.sha256(body).digest(),"sha256")):raise ValueError("HMAC")
    if abs(int(time.time())-stamp)>10:raise ValueError("freshness")
    return kind,mid,n,nonce,body
def parse(raw):
    head,sep,body=raw.partition(b"\r\n\r\n")
    if not sep or body:raise ValueError("SIP framing")
    lines=head.decode("ascii").split("\r\n");h={}
    for line in lines[1:]:
        k,v=line.split(":",1);h.setdefault(k.lower(),[]).append(v.strip())
    if one(h,"content-length")!="0":raise ValueError("length")
    return lines[0],h
def one(h,k):
    v=h[k.lower()]
    if len(v)!=1:raise ValueError("duplicate "+k)
    return v[0]
def wire(lines):return "\r\n".join(lines+["Content-Length: 0","",""]).encode("ascii")
def response(h,value):
    to=one(h,"to")
    if ";tag=" not in to:to+=";tag=lab-uas"
    return wire(["SIP/2.0 200 OK",*["Via: "+v for v in h["via"]],"From: "+one(h,"from"),
                 "To: "+to,"Call-ID: "+one(h,"call-id"),"CSeq: "+one(h,"cseq"),"X-CU-Response: "+value])
def slave():
    owner=1;epoch=1;deadline=a.start+LEASE;seen={1:0,3:0}
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(SLAVE);sock.settimeout(.1);event("ready",owner=owner,epoch=epoch)
        while time.monotonic_ns()<a.end+500_000_000:
            try:raw,peer=sock.recvfrom(65535)
            except socket.timeout:continue
            try:
                assert peer==PROXY
                start,h=parse(raw);assert start.startswith("OPTIONS ") and one(h,"cseq")=="1 OPTIONS"
                value=one(h,"x-cu-request");kind,mid,n,nonce,body=decode(value)
                assert kind==0x11 and not body
                if n<=seen[mid]:raise ValueError("replay")
                seen[mid]=n;now=time.monotonic_ns()
                if mid!=owner and now>=deadline:
                    previous=owner;owner=mid;epoch+=1
                    event("transfer",previous=previous,owner=owner,epoch=epoch)
                granted=(mid==owner)
                if granted:deadline=now+LEASE
                payload=struct.pack("!HI",owner,epoch)+(REPORT if granted else b"")
                answer=encode(0x12 if granted else 0x13,mid,n,nonce,payload)
                call=one(h,"call-id");sock.sendto(response(h,answer),peer)
                event("decision",mid=mid,cycle=n,call_id=call,grant=granted,owner=owner,epoch=epoch,
                      request_header=value,response_header=answer)
            except Exception as exc:event("error",detail=repr(exc))
def master():
    mid=1 if a.role=="primary" else 3
    ip,port=MASTER[mid];state=out/(a.role+".cycle")
    n=int(state.read_text()) if state.exists() else 0
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((ip,port));sock.settimeout(.025);event("ready",mid=mid,cycle=n,pid=os.getpid())
        now=time.monotonic_ns();phase=0 if mid==1 else POLL//2
        due=a.start+phase
        if due<now:due+=((now-due+POLL-1)//POLL)*POLL
        while due<a.end:
            time.sleep(max(0,(due-time.monotonic_ns())/1e9))
            if time.monotonic_ns()>=a.end:break
            n+=1;tmp=state.with_suffix(".tmp");tmp.write_text(str(n));os.replace(tmp,state)
            nonce=secrets.randbits(64);call=secrets.token_hex(12)+"@lab.invalid"
            via=f"SIP/2.0/UDP {ip}:{port};branch=z9hG4bK"+secrets.token_hex(10)
            value=encode(0x11,mid,n,nonce)
            raw=wire(["OPTIONS sip:monitor@127.0.0.3:5091 SIP/2.0","Via: "+via,"Max-Forwards: 70",
                      f"From: <sip:master{mid}@lab.invalid>;tag=lab-{mid}","To: <sip:monitor@lab.invalid>",
                      "Call-ID: "+call,"CSeq: 1 OPTIONS",f"Contact: <sip:master{mid}@{ip}:{port}>",
                      "X-CU-Request: "+value])
            sent=time.monotonic_ns()
            event("send",mid=mid,cycle=n,call_id=call,request_header=value)
            sock.sendto(raw,PROXY)
            limit=sent+150_000_000;accepted=False
            while time.monotonic_ns()<limit:
                try:data,peer=sock.recvfrom(65535)
                except socket.timeout:continue
                try:
                    start,h=parse(data)
                    if one(h,"call-id")!=call:
                        event("unmatched",call_id=one(h,"call-id"));continue
                    assert peer==PROXY and start=="SIP/2.0 200 OK"
                    assert one(h,"cseq")=="1 OPTIONS" and h["via"]==[via]
                    answer=one(h,"x-cu-response")
                    kind,rm,rn,rnonce,payload=decode(answer)
                    assert (rm,rn,rnonce)==(mid,n,nonce)
                    assert kind in (0x12,0x13) and len(payload)>=6
                    owner,epoch=struct.unpack("!HI",payload[:6]);grant=kind==0x12
                    assert grant==(owner==mid) and payload[6:]==(REPORT if grant else b"")
                    event("receive",mid=mid,cycle=n,call_id=call,grant=grant,owner=owner,epoch=epoch,
                          request_header=value,response_header=answer,rtt_ms=(time.monotonic_ns()-sent)/1e6)
                    accepted=True;break
                except Exception as exc:event("error",detail=repr(exc),call_id=call)
            if not accepted:event("timeout",mid=mid,cycle=n,call_id=call)
            due+=POLL
            while due<time.monotonic_ns():due+=POLL
try:
    if a.role=="slave":slave()
    else:master()
finally:log.close()
