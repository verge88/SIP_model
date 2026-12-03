"""Produce matured one-second cohorts with independent probe traffic.
All report features are offline calculations, not payloads of the synthetic KIE.
A cohort is released at its end plus two seconds; no later packets enter features.
"""
import csv,json,math,sys
from collections import defaultdict,Counter
from pathlib import Path
out=Path(sys.argv[1])
m=json.loads((out/"metrics.json").read_text())
pm=json.loads((out/"pcap_metrics.json").read_text())
assert m["passed"] and pm["pcap_verified"]
assert m["duration_s"]==128
assert "0 packets dropped by kernel" in (out/"capture.log").read_text().splitlines()
t0=m["acquisition_start_ns"]/1e9
rows=[json.loads(line) for line in (out/"reassembled_sip.jsonl").open()]
legs={}
for name,src,dst in (("ingress","127.0.0.1","127.0.0.2"),("forward","127.0.0.2","127.0.0.3"),
                     ("return","127.0.0.3","127.0.0.2"),("egress","127.0.0.2","127.0.0.1")):
    legs[name]=[r for r in rows if (r["src"],r["dst"])==(src,dst)]
def key(r):return r["call"],r["seq"]
def stamp(r):return float(r["time"])
def first(rr,pred):
    d={}
    for r in rr:
        if pred(r):
            k=key(r);d[k]=min(d.get(k,float("inf")),stamp(r))
    return d
def req(method):return lambda r:r["method"]==method
def ok(method):return lambda r:r["status"]=="200" and r["cseq"]==method
def options(rr):
    return {key(r):r for r in rr if r["method"]=="OPTIONS" or ok("OPTIONS")(r)}
inv=first(legs["ingress"],req("INVITE"))
success=first(legs["return"],ok("INVITE"))
ack=first(legs["forward"],req("ACK"))
bye=first(legs["ingress"],req("BYE"))
bye_return=first(legs["return"],ok("BYE"))
bye_egress=first(legs["egress"],ok("BYE"))
assert len(inv)==pm["unique_invite"]
with (out/"probe_attempts.csv").open() as f:probes=list(csv.DictReader(f))
with (out/"kie_attempts.csv").open() as f:kies=list(csv.DictReader(f))
assert len(probes)==len(kies)==640
assert {x["call_id"] for x in probes}.isdisjoint(x["call_id"] for x in kies)
opt={name:options(rr) for name,rr in legs.items()}
def header(r,name):
    text=bytes.fromhex(r["payload"]).split(b"\r\n\r\n",1)[0].decode("ascii")
    return [v.strip() for line in text.split("\r\n")[1:] if ":" in line
            for k,v in [line.split(":",1)] if k.lower()==name]
for x in probes:
    k=(x["call_id"],"1")
    if x["outcome"]=="on_time":
        assert all(k in v for v in opt.values()),(k,"probe missing on a leg")
        assert not header(opt["ingress"][k],"x-cu-request")
        assert not header(opt["forward"][k],"x-cu-request")
        assert not header(opt["return"][k],"x-cu-response")
        assert not header(opt["egress"][k],"x-cu-response")
def by_interval(x):return (int(x["cycle"])-1)//5
# Each scheduled cohort is independently identified by send cycle.
probe_bins=defaultdict(list);kie_bins=defaultdict(list)
for x in probes:probe_bins[by_interval(x)].append(x)
for x in kies:kie_bins[by_interval(x)].append(x)
buckets=defaultdict(set)
for k,t in inv.items():buckets[max(0,int(math.floor(t-t0)))].add(k)
method_bins=defaultdict(Counter)
METHODS=("invite","ack","bye","register","options","cancel","subscribe","notify","other")
for r in legs["forward"]:
    j=int(math.floor(stamp(r)-t0));method=r["method"].lower()
    if method and j>=0:method_bins[j][method if method in METHODS else "other"]+=1
features=[]
for j in range(128):
    cutoff=t0+j+3
    group=buckets[j]
    completed={k for k in group if k in success and success[k]<=cutoff}
    matched={k for k in completed if k in ack and success[k]<=ack[k]<=cutoff}
    callids={k[0] for k in group}
    passive={k for k,v in bye_return.items() if k[0] in callids and v<=cutoff}
    forwarded={k for k in passive if k in bye_egress and bye_return[k]<=bye_egress[k]<=cutoff}
    pp=probe_bins[j];kk=kie_bins[j]
    assert len(pp)==len(kk)==5
    pgood=sum(x["outcome"]=="on_time" for x in pp)
    kgood=sum(x["outcome"]=="on_time" for x in kk)
    c=method_bins[j];total=sum(c.values())
    shares=[c[k]/total for k in METHODS] if total else [0.]*len(METHODS)
    dom=max(shares)/max(.001,1-max(shares));ratio=shares[0]/max(.001,shares[1])
    features.append(dict(replicate=m["replicate"],transport=m["transport"],scenario=m["scenario"],rate=m["rate"],interval=j,
                         cohort_release_s=j+3,invite=len(group),upstream_200=len(completed),matched_ack=len(matched),
                         ack_deficit=len(completed-matched),passive_sent=len(passive),passive_received=len(forwarded),
                         probe_sent=len(pp),probe_on_time=pgood,probe_fail=len(pp)-pgood,kie_sent=len(kk),kie_on_time=kgood,
                         cu_delivered=int(kgood>0),primary_observer_valid=1,method_messages=total,
                         **{"obs_ratio_"+k:round(v,3) for k,v in zip(METHODS,shares)},
                         obs_method_dominance_ratio=round(dom,3),obs_invite_ack_ratio=round(ratio,3)))
with (out/"ticd_features.csv").open("w") as f:
    w=csv.DictWriter(f,fieldnames=list(features[0]));w.writeheader();w.writerows(features)
assert sum(x["probe_on_time"] for x in features)==m["probe_on_time"]
assert sum(x["kie_on_time"] for x in features)==m["kie_completed"]
assert all(x["ack_deficit"]>=0 and x["passive_sent"]>=x["passive_received"] for x in features)
summary=dict(rows=len(features),probes=len(probes),probe_on_time=m["probe_on_time"],kie_on_time=m["kie_completed"],
             observed_invite=sum(x["invite"] for x in features),upstream_200=sum(x["upstream_200"] for x in features),
             matched_ack=sum(x["matched_ack"] for x in features),ack_deficit=sum(x["ack_deficit"] for x in features),
             passive_sent=sum(x["passive_sent"] for x in features),passive_received=sum(x["passive_received"] for x in features),
             source="laboratory capture; offline derived features; separate plain OPTIONS")
(out/"feature_summary.json").write_text(json.dumps(summary,indent=2))
print("TICD_FEATURES",json.dumps(summary),flush=True)
