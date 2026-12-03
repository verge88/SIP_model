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
assert len(calls)==m["calls_expected"],len(calls)
assert calls==inv(to_uas)==ok(from_uas,"INVITE")==ok(from_proxy,"INVITE")==ack(to_proxy)==ack(to_uas)
assert len(bye(to_proxy))==len(calls)
assert bye(to_proxy)==bye(to_uas)==ok(from_uas,"BYE")==ok(from_proxy,"BYE")
assert {c for c,_ in bye(to_uas)}=={c for c,_ in calls}
attempts=json.loads((out/"attempts.json").read_text())
events=json.loads((out/"agent_events.json").read_text())
prepared={x["call_id"]:x for x in events if x["kind"]=="response_prepared"}
q=leg("127.0.0.2","127.0.0.3",5060,5091)
ans=leg("127.0.0.3","127.0.0.2",5091,5060)
q2=leg("127.0.0.1","127.0.0.2",5090,5060)
ans2=leg("127.0.0.2","127.0.0.1",5060,5090)
def match(rows,k,request):
    rr=[r for r in rows if r["call"]==k["call_id"] and r["seq"]=="1" and
        (r["method"]=="OPTIONS" if request else r["status"]=="200" and r["cseq"]=="OPTIONS")]
    field="x-cu-request" if request else "x-cu-response"
    expected=k["request_header"] if request else prepared.get(k["call_id"],{}).get("response_header")
    for r in rr:
        _,h,_=headers(bytes.fromhex(r["payload"]))
        assert expected is not None and h.get(field)==[expected],(k["cycle"],field,"header mismatch")
    return rr
details=[]
for k in attempts:
    legs=[match(q2,k,True),match(q,k,True),match(ans,k,False),match(ans2,k,False)]
    found=[bool(x) for x in legs]
    if k["outcome"]=="verified":
        assert all(found) and k["response_header"]==prepared[k["call_id"]]["response_header"],(k["cycle"],found)
    details.append(dict(cycle=k["cycle"],call_id=k["call_id"],outcome=k["outcome"],
                        master_to_proxy=found[0],proxy_to_slave=found[1],slave_to_proxy=found[2],proxy_to_master=found[3],
                        response_wire_bytes=[len(bytes.fromhex(r["payload"])) for r in legs[2]],
                        forwarded_response_wire_bytes=[len(bytes.fromhex(r["payload"])) for r in legs[3]]))
(out/"pcap_diagnostics.json").write_text(json.dumps(details,indent=2))
assert len(attempts)==m["attempted"]==5
assert sum(x["outcome"]=="verified" for x in details)==m["verified"]
v=dict(pcap_verified=True,unique_invite=len(calls),unique_invite_2xx=len(ok(from_uas,"INVITE")),
       unique_ack=len(ack(to_uas)),unique_bye=len(bye(to_uas)),
       kie_verified=m["verified"],**{k:sum(x[k] for x in details) for k in ("master_to_proxy","proxy_to_slave","slave_to_proxy","proxy_to_master")})
(out/"pcap_metrics.json").write_text(json.dumps(v,indent=2))
print("PCAP_RESULT",json.dumps(v))
