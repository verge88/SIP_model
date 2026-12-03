"""Independent PCAP checks: observe real messages on both proxy legs."""
import csv,json,sys
from pathlib import Path
out=Path(sys.argv[1])
m=json.loads((out/"metrics.json").read_text())
keys=["frame","time","src","dst","sport","dport","method","status","call","seq","cseq","payload"]
with (out/"sip_frames.tsv").open() as f:
    rows=[dict(zip(keys,line.rstrip("\n").split("\t"))) for line in f]
def leg(src,dst,sport,dport):
    return [r for r in rows if (r["src"],r["dst"],r["sport"],r["dport"])==(src,dst,str(sport),str(dport))]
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
def read(role):
    return [json.loads(x) for x in (out/(role+".jsonl")).read_text().splitlines()]
receives=[r for role in ("primary","reserve") for r in read(role) if r["event"]=="receive"]
decisions=[r for r in read("slave") if r["event"]=="decision"]
q=leg("127.0.0.2","127.0.0.3",5060,5091)
ans=leg("127.0.0.3","127.0.0.2",5091,5060)
def header(r,name):
    raw=bytes.fromhex(r["payload"].replace(":",""))
    head=raw.split(b"\r\n\r\n",1)[0].decode("ascii")
    return [v.strip() for line in head.split("\r\n")[1:] if ":" in line
            for key,v in [line.split(":",1)] if key.lower()==name.lower()]
missing=[]
def match(k,leg_rows,label,is_request):
    matched=[r for r in leg_rows if r["call"]==k["call_id"] and r["seq"]=="1" and
             (r["method"]=="OPTIONS" if is_request else r["status"]=="200" and r["cseq"]=="OPTIONS")]
    field="X-CU-Request" if is_request else "X-CU-Response"
    expected=k["request_header"] if is_request else k["response_header"]
    if not matched or not all(header(r,field)==[expected] for r in matched):
        missing.append({"call_id":k["call_id"],"leg":label,"frames":[r["frame"] for r in matched]})
for k in decisions:
    ip,port=("127.0.0.1",5090) if k["mid"]==1 else ("127.0.0.4",5092)
    match(k,leg(ip,"127.0.0.2",port,5060),"master_to_proxy",True)
    match(k,q,"proxy_to_slave",True)
    match(k,ans,"slave_to_proxy",False)
for k in receives:
    ip,port=("127.0.0.1",5090) if k["mid"]==1 else ("127.0.0.4",5092)
    match(k,leg("127.0.0.2",ip,5060,port),"proxy_to_master",False)
assert len(receives)==m["accepted_responses"] and len(decisions)==m["slave_decisions"]
(out/"pcap_diagnostics.json").write_text(json.dumps({"missing":missing,"receives":len(receives),"decisions":len(decisions)},indent=2))
assert not missing,missing
# Compare first observed INVITE and 200 at the proxy ingress. No retransmission double counts.
first={}
for r in to_proxy:
    if r["method"]=="INVITE":first.setdefault((r["call"],r["seq"]),float(r["time"]))
final={}
for r in from_proxy:
    if r["status"]=="200" and r["cseq"]=="INVITE":
        final.setdefault((r["call"],r["seq"]),float(r["time"]))
lat=sorted((final[k]-first[k])*1000 for k in calls)
assert all(x>=0 for x in lat)
from statistics import median
v=dict(pcap_verified=True,unique_invite=len(calls),unique_invite_2xx=len(ok(from_uas,"INVITE")),
       unique_ack=len(ack(to_uas)),unique_bye=len(bye(to_uas)),kie_verified=len(receives),slave_decisions_verified=len(decisions),
       call_median_ms=median(lat),call_p95_ms=lat[(95*len(lat)+99)//100-1])
(out/"pcap_metrics.json").write_text(json.dumps(v,indent=2))
print("PCAP_RESULT",json.dumps(v))
