"""Independent PCAP checks: observe real messages on both proxy legs."""
import csv,json,sys
from pathlib import Path
out=Path(sys.argv[1])
m=json.loads((out/"metrics.json").read_text())
# Independently reconstruct SIP from captured transport payloads. TCP
# sequence ranges are checked for gaps and conflicting retransmissions.
from collections import defaultdict
from bisect import bisect_left
import re
keys=["frame","time","src","dst","usport","udport","udp","stream","seq","tcp"]
packets=[]
with (out/"transport_frames.tsv").open() as f:
    for line in f:
        vals=line.rstrip("\n").split("\t")
        assert len(vals)==len(keys),(len(vals),line[:100])
        packets.append(dict(zip(keys,vals)))
rows=[]
streams=defaultdict(list)
def raw_bytes(s):return bytes.fromhex(s.replace(":",""))
def headers(raw):
    head,sep,body=raw.partition(b"\r\n\r\n")
    assert sep,"missing SIP header separator"
    lines=head.decode("ascii").split("\r\n")
    h=defaultdict(list)
    for line in lines[1:]:
        assert ":" in line,line
        k,v=line.split(":",1);h[k.lower()].append(v.strip())
    return lines[0],h,body
def single(h,*keys):
    v=[s for k in keys for s in h.get(k,[])]
    assert len(v)==1,(keys,v)
    return v[0]
def emit(raw,p):
    start,h,body=headers(raw)
    assert int(single(h,"content-length","l"))==len(body)
    seq,cseq=single(h,"cseq").split()
    if start.startswith("SIP/2.0 "):
        method="";status=start.split()[1]
    else:
        method=start.split()[0];status=""
    rows.append(dict(frame=p["frame"],time=p["time"],src=p["src"],dst=p["dst"],
                    method=method,status=status,call=single(h,"call-id","i"),
                    seq=seq,cseq=cseq,payload=raw.hex()))
for p in packets:
    if p["udp"]:
        assert m["transport"]=="udp"
        emit(raw_bytes(p["udp"]),p)
    elif p["tcp"]:
        assert m["transport"]=="tcp"
        streams[(p["stream"],p["src"],p["dst"])].append(p)
for key,segments in streams.items():
    segments.sort(key=lambda p:(int(p["seq"]),int(p["frame"])))
    data=bytearray();ends=[];owners=[]
    for p in segments:
        offset=int(p["seq"])-1
        raw=raw_bytes(p["tcp"])
        assert 0<=offset<=len(data),(key,"TCP sequence gap",offset,len(data))
        overlap=min(len(raw),len(data)-offset)
        assert data[offset:offset+overlap]==raw[:overlap],(key,"conflicting TCP bytes")
        if overlap<len(raw):
            data.extend(raw[overlap:]);ends.append(len(data));owners.append(p)
    pos=0
    while pos<len(data):
        if data[pos:pos+2]==b"\r\n":pos+=2;continue
        end=data.find(b"\r\n\r\n",pos)
        assert end>=0,(key,"incomplete SIP header",pos)
        head=data[pos:end]
        lengths=re.findall(rb"(?im)^(?:Content-Length|l):[ \t]*(\d+)\r?$",head)
        assert len(lengths)==1,(key,"bad SIP length")
        stop=end+4+int(lengths[0])
        assert stop<=len(data),(key,"incomplete SIP body")
        a=bisect_left(ends,pos+1);b=bisect_left(ends,stop)
        owner=max(owners[a:b+1],key=lambda p:(float(p["time"]),int(p["frame"])))
        emit(bytes(data[pos:stop]),owner);pos=stop
rows.sort(key=lambda r:(float(r["time"]),int(r["frame"])))
with (out/"reassembled_sip.jsonl").open("w") as f:
    for row in rows:f.write(json.dumps(row)+"\n")
def leg(src,dst,sport,dport):
    return [r for r in rows if (r["src"],r["dst"])==(src,dst)]
to_proxy=leg("127.0.0.1","127.0.0.2",5080,5060)
to_uas=leg("127.0.0.2","127.0.0.3",5060,5070)
from_uas=leg("127.0.0.3","127.0.0.2",5070,5060)
from_proxy=leg("127.0.0.2","127.0.0.1",5060,5080)
def inv(rows):return {(r["call"],r["seq"]) for r in rows if r["method"]=="INVITE"}
def ack(rows):return {(r["call"],r["seq"]) for r in rows if r["method"]=="ACK"}
def ok(rows,method):return {(r["call"],r["seq"]) for r in rows if r["status"]=="200" and r["cseq"]==method}
def bye(rows):return {(r["call"],r["seq"]) for r in rows if r["method"]=="BYE"}
calls=inv(to_proxy)
assert 0<len(calls)<=m["calls_expected"],len(calls)
if m["scenario"]=="clean":
    assert len(calls)==m["calls_expected"]
    assert calls==inv(to_uas)==ok(from_uas,"INVITE")==ok(from_proxy,"INVITE")==ack(to_proxy)==ack(to_uas)
    assert len(bye(to_proxy))==len(calls)
    assert bye(to_proxy)==bye(to_uas)==ok(from_uas,"BYE")==ok(from_proxy,"BYE")
    assert {c for c,_ in bye(to_uas)}=={c for c,_ in calls}
with (out/"kie.csv").open() as f:kies=list(csv.DictReader(f))
q=leg("127.0.0.2","127.0.0.3",5060,5091)
ans=leg("127.0.0.3","127.0.0.2",5091,5060)
q2=leg("127.0.0.1","127.0.0.2",5090,5060)
ans2=leg("127.0.0.2","127.0.0.1",5060,5090)
def header(r,name):
    raw=bytes.fromhex(r["payload"].replace(":",""))
    head=raw.split(b"\r\n\r\n",1)[0].decode("ascii")
    return [v.strip() for line in head.split("\r\n")[1:] if ":" in line
            for key,v in [line.split(":",1)] if key.lower()==name.lower()]
missing=[]
for k in kies:
    pair=(k["call_id"],"1")
    for label,leg_rows,is_request in (("master_to_proxy",q2,True),("proxy_to_slave",q,True),
                                        ("slave_to_proxy",ans,False),("proxy_to_master",ans2,False)):
        matched=[r for r in leg_rows if (r["call"],r["seq"])==pair and
                 (r["method"]=="OPTIONS" if is_request else r["status"]=="200" and r["cseq"]=="OPTIONS")]
        field="X-CU-Request" if is_request else "X-CU-Response"
        expected=k["request_header"] if is_request else k["response_header"]
        if not matched or not all(header(r,field)==[expected] for r in matched):
            missing.append({"cycle":k["cycle"],"call_id":k["call_id"],"leg":label,
                            "frames":[r["frame"] for r in matched],
                            "problem":"missing transaction" if not matched else "header mismatch"})
diag={"expected_kie":len(kies),"missing_or_mismatched":missing,
      "observed_options":{"master_to_proxy":sum(r["method"]=="OPTIONS" for r in q2),
                          "proxy_to_slave":sum(r["method"]=="OPTIONS" for r in q),
                          "slave_to_proxy_200":len(ok(ans,"OPTIONS")),
                          "proxy_to_master_200":len(ok(ans2,"OPTIONS"))}}
(out/"pcap_diagnostics.json").write_text(json.dumps(diag,indent=2))
print("PCAP_DIAGNOSTICS",json.dumps(diag),flush=True)
assert not missing,missing
# Compare first observed INVITE and 200 at the proxy ingress. No retransmission double counts.
first={}
for r in to_proxy:
    if r["method"]=="INVITE":first.setdefault((r["call"],r["seq"]),float(r["time"]))
final={}
for r in from_proxy:
    if r["status"]=="200" and r["cseq"]=="INVITE":
        final.setdefault((r["call"],r["seq"]),float(r["time"]))
lat=sorted((final[k]-first[k])*1000 for k in calls & final.keys() if final[k]>=first[k])
assert lat
from statistics import median
import math
first_invite=min(first.values())
last_invite=max(first.values())
last_bye=max([last_invite]+[float(r["time"]) for r in from_proxy if r["status"]=="200" and r["cseq"]=="BYE"])
span=last_invite-first_invite
kie_ids={k["call_id"] for k in kies}
kie_times={}
for r in q2:
    if r["method"]=="OPTIONS" and r["call"] in kie_ids:
        kie_times.setdefault(r["call"],float(r["time"]))
v=dict(call_actual_rate=(len(calls)-1)/span if span else None,
       call_span_s=span,concurrent_kie=sum(first_invite<=t<=last_bye for t in kie_times.values()),
       call_p99_ms=lat[math.ceil(.99*len(lat))-1],pcap_verified=True,unique_invite=len(calls),unique_invite_2xx=len(ok(from_uas,"INVITE")),
       invite_at_uas=len(inv(to_uas)),invite_2xx_at_master=len(ok(from_proxy,"INVITE")),
       matched_invite_rtt=len(lat),ack_at_master=len(ack(to_proxy)),bye_2xx_at_master=len(ok(from_proxy,"BYE")),
       invite_retrans_observed=sum(r["method"]=="INVITE" for r in to_proxy)-len(calls),
       unique_ack=len(ack(to_uas)),unique_bye=len(bye(to_uas)),kie_verified=len(kies),
       call_median_ms=median(lat),call_p95_ms=lat[(95*len(lat)+99)//100-1])
(out/"pcap_metrics.json").write_text(json.dumps(v,indent=2))
print("PCAP_RESULT",json.dumps(v))
