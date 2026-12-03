"""Replay validated laboratory captures; no synthetic messages injected into network.
Compare leg-specific transaction sets and exact TICD report algebra on replayed fields."""
import argparse, csv, json, math, collections, pathlib
p=argparse.ArgumentParser()
p.add_argument("--root",required=True)
p.add_argument("--transport",choices=("udp","tcp"),required=True)
p.add_argument("--replicate",type=int,required=True)
p.add_argument("--out",required=True)
a=p.parse_args()
root=pathlib.Path(a.root);out=pathlib.Path(a.out);out.mkdir(parents=True,exist_ok=True)
METHODS=("invite","ack","bye","register","options","cancel","subscribe","notify","other")
SCENARIOS=("clean","delay10","delay40","jitter20","loss05","loss2")
Q=.001
def votes(shares,dom,ratio,valid,delivered):
    # Scalar implementation of report_votes from study/ticd-report-consistency.
    if not valid or not delivered or not all(math.isfinite(x) for x in shares+[dom]):return False
    total=sum(shares);largest=max(shares);rem=max(.001,total-largest)
    rounding=.5*len(METHODS)*Q+1e-12
    bad_total=abs(total-1)>max(.012,rounding)
    bad_dom=abs(dom*rem-largest)>.07*rem+max(.005,rounding)*(1+abs(dom))
    ack=max(.001,shares[1]);e=abs(shares[0]-ratio*ack)
    bad_pair=math.isfinite(ratio) and e>.060*ack+(.5*Q+1e-6)*(1+abs(ratio))
    return bad_total or bad_dom or bad_pair
def key(r):return r["call"],r["seq"]
def ids(rows,method,status=None):
    if status is None:return {key(r) for r in rows if r["method"]==method}
    return {key(r) for r in rows if r["cseq"]==method and r["status"]==status}
def report(rows):
    c=collections.Counter()
    for r in rows:
        method=r["method"].lower()
        if method:c[method if method in METHODS else "other"]+=1
    n=sum(c.values())
    if not n:return None
    s=[c[m]/n for m in METHODS]
    # Define floor convention before rounding, as in TICD identity.
    dom=max(s)/max(.001,1-max(s));ratio=s[0]/max(.001,s[1])
    return [round(x,3) for x in s],round(dom,3),round(ratio,3)
all_rows=[];features=[];checks=[]
for scenario in SCENARIOS:
    d=root/scenario
    m=json.loads((d/"metrics.json").read_text())
    pm=json.loads((d/"pcap_metrics.json").read_text())
    assert m["replicate"]==a.replicate and m["transport"]==a.transport and m["scenario"]==scenario
    assert m["passed"] and pm["pcap_verified"]
    assert "0 packets dropped by kernel" in (d/"capture.log").read_text().splitlines()
    rows=[json.loads(line) for line in (d/"reassembled_sip.jsonl").open()]
    legs={}
    for name,src,dst in (("ingress","127.0.0.1","127.0.0.2"),("forward","127.0.0.2","127.0.0.3"),
                         ("return","127.0.0.3","127.0.0.2"),("egress","127.0.0.2","127.0.0.1")):
        legs[name]=[r for r in rows if (r["src"],r["dst"])==(src,dst)]
    inv=ids(legs["ingress"],"INVITE")
    assert len(inv)==pm["unique_invite"] and inv
    # Assign dialogs by time of first INVITE at master-facing capture.
    # Whole-dialog cohorts, including completion after the cohort boundary.
    first={}
    for r in legs["ingress"]:
        if r["method"]=="INVITE":first.setdefault(key(r),float(r["time"]))
    t0=min(first.values())
    cohort=collections.defaultdict(set)
    for k,t in first.items():cohort[int((t-t0)//1)].add(k)
    total={k:0 for k in ("invite","forward_invite","return_200","egress_200","ack_ingress","ack_forward","bye_ingress","bye_forward","bye_return_200","bye_egress_200")}
    for i,group in sorted(cohort.items()):
        callids={k[0] for k in group}
        leg={n:[r for r in rr if r["call"] in callids] for n,rr in legs.items()}
        sets={"invite":group,"forward_invite":ids(leg["forward"],"INVITE"),
              "return_200":ids(leg["return"],"INVITE","200"),"egress_200":ids(leg["egress"],"INVITE","200"),
              "ack_ingress":ids(leg["ingress"],"ACK"),"ack_forward":ids(leg["forward"],"ACK"),
              "bye_ingress":ids(leg["ingress"],"BYE"),"bye_forward":ids(leg["forward"],"BYE"),
              "bye_return_200":ids(leg["return"],"BYE","200"),"bye_egress_200":ids(leg["egress"],"BYE","200")}
        counts={k:len(v) for k,v in sets.items()}
        for k,v in counts.items():total[k]+=v
        # Exact set differences are measured, not interpreted automatically as attacks.
        missing_ack=len(sets["egress_200"]-sets["ack_ingress"])
        missing_forward_ack=len(sets["ack_ingress"]-sets["ack_forward"])
        missing_invite=len(group-sets["forward_invite"])
        missing_200=len(sets["return_200"]-sets["egress_200"])
        all_rows.append(dict(replicate=a.replicate,transport=a.transport,scenario=scenario,cohort=i,**counts,
                             missing_ack=missing_ack,missing_forward_ack=missing_forward_ack,
                             missing_forward_invite=missing_invite,missing_forward_200=missing_200))
    assert total["invite"]==pm["unique_invite"]
    assert total["return_200"]==pm["unique_invite_2xx"]
    assert total["ack_forward"]==pm["unique_ack"]
    assert total["bye_forward"]==pm["unique_bye"]
    if scenario=="clean":
        assert len(set(total.values()))==1,total
    # Fixed wall-clock windows; method shares include OPTIONS and retransmissions.
    # No cohort lookahead is used for these causal report fields.
    buckets=collections.defaultdict(list)
    for r in legs["forward"]:
        j=int((float(r["time"])-t0)//1)
        if j>=0:buckets[j].append(r)
    raw=[]
    for j in range(15):
        result=report(buckets[j])
        if result is None:continue
        shares,dom,ratio=result
        raw.append((j,shares,dom,ratio))
        features.append(dict(replicate=a.replicate,transport=a.transport,scenario=scenario,interval=j,
                             **{f"share_{m}":x for m,x in zip(METHODS,shares)},dominance=dom,invite_ack=ratio,
                             method_messages=sum(bool(r["method"]) for r in buckets[j])))
    assert len(raw)>=14,(scenario,len(raw))
    # Counterfactual report fixtures: change report values only, not captured traffic.
    # Frozen TICD report rule (2 contradictions in 6 windows; reset on gaps/observer loss).
    for case in ("honest","sum_corrupt","ratio_corrupt","consistent_false","missing_delivery","observer_outage"):
        history=[];previous=None;positives=0;alarms=0;first_alarm=None;raw_hits=0;outside=0
        for j,s,dom,ratio in raw:
            shares=s.copy();active=4<=j<=9;valid=True;delivered=True
            if active and case=="sum_corrupt":shares[0]+=.15
            if active and case=="ratio_corrupt":ratio+=1.0
            if active and case=="consistent_false":
                shares=[.2,.2,.2,0,.4,0,0,0,0];dom=.667;ratio=1.0
            if active and case=="missing_delivery":shares[0]+=.15;delivered=False
            if active and case=="observer_outage":shares[0]+=.15;valid=False
            if previous is None or j!=previous+1 or not valid:history=[]
            hit=votes(shares,dom,ratio,valid,delivered)
            history=(history+[int(hit)])[-6:]
            alarm=valid and sum(history)>=2
            previous=j
            raw_hits+=int(hit)
            if active:
                positives+=1;alarms+=int(alarm)
                if alarm and first_alarm is None:first_alarm=j
            elif alarm:outside+=1
        if case in ("sum_corrupt","ratio_corrupt"):assert alarms>=4,(scenario,case,alarms)
        if case in ("honest","consistent_false","missing_delivery","observer_outage"):assert alarms==0 and outside==0,(scenario,case,alarms,outside)
        checks.append(dict(replicate=a.replicate,transport=a.transport,scenario=scenario,case=case,
                           windows=len(raw),intervention_windows=positives,raw_votes=raw_hits,
                           intervention_alarms=alarms,first_alarm=first_alarm,other_alarms=outside))
    print("INVARIANTS",scenario,json.dumps(total),flush=True)
def write(name,items):
    with (out/name).open("w") as f:
        w=csv.DictWriter(f,fieldnames=list(items[0]));w.writeheader();w.writerows(items)
write("cohorts.csv",all_rows);write("report_features.csv",features);write("report_checks.csv",checks)
(out/"metrics.json").write_text(json.dumps(dict(replicate=a.replicate,transport=a.transport,source_run=47133240780,
    scenarios=len(SCENARIOS),cohorts=len(all_rows),report_windows=len(features),checks=len(checks),passed=True),indent=2))
