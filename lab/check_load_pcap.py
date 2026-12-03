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
lat=sorted((final[k]-first[k])*1000 for k in calls)
assert all(x>=0 for x in lat)
from statistics import median
import math
first_invite=min(first.values())
last_invite=max(first.values())
last_bye=max(float(r["time"]) for r in from_proxy if r["status"]=="200" and r["cseq"]=="BYE")
span=last_invite-first_invite
kie_ids={k["call_id"] for k in kies}
kie_times={}
for r in q2:
    if r["method"]=="OPTIONS" and r["call"] in kie_ids:
        kie_times.setdefault(r["call"],float(r["time"]))
v=dict(call_actual_rate=(len(calls)-1)/span if span else None,
       call_span_s=span,concurrent_kie=sum(first_invite<=t<=last_bye for t in kie_times.values()),
       call_p99_ms=lat[math.ceil(.99*len(lat))-1],pcap_verified=True,unique_invite=len(calls),unique_invite_2xx=len(ok(from_uas,"INVITE")),
       unique_ack=len(ack(to_uas)),unique_bye=len(bye(to_uas)),kie_verified=len(kies),
       call_median_ms=median(lat),call_p95_ms=lat[(95*len(lat)+99)//100-1])
(out/"pcap_metrics.json").write_text(json.dumps(v,indent=2))
print("PCAP_RESULT",json.dumps(v))
