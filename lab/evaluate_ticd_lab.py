"""Preregistered laboratory adaptation of the TICD physical/report channels.

Not the complete simulator-trained ReportConsistencyTICD. The laboratory has
round-trip OPTIONS outcomes, matured 200/ACK cohorts, and passive BYE closure,
not the original directional loss, multi-node zone context, or independent
policy audit. Only report algebra and confirmation logic are retained exactly
for available inputs. All perturbations below are offline feature fixtures.
"""
import argparse,csv,hashlib,json,math,random,statistics as st
from collections import defaultdict,deque
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--input",required=True)
p.add_argument("--out",required=True)
a=p.parse_args()
root=Path(a.input);out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
SOURCE_RUN=47143939674
METHODS=("invite","ack","bye","register","options","cancel","subscribe","notify","other")
WIDTHS=(16,32,48)
START,STOP=48,80
CASES=("honest","sum_corrupt","ratio_corrupt","consistent_false",
       "physical_mild","physical_strong","combined","missing_delivery","observer_outage")
ANOMALIES={"sum_corrupt","ratio_corrupt","consistent_false","physical_mild","physical_strong","combined"}
PROPORTIONS={"physical_mild":.05,"physical_strong":.20,"combined":.20}
Q=.001
def mean(v):return st.mean(v) if v else None
def quantile(v,p):
    v=sorted(v)
    return v[min(len(v)-1,math.ceil(p*(len(v)-1)))]
def load():
    summary=json.loads((root/"aggregate.json").read_text())
    assert summary["complete"] is True and summary["trials"]==summary["passed"]==60,summary
    assert summary["split"]=={"reference":2304,"calibration":1728,"test":1728}
    raw=(root/"features.csv").read_bytes()
    groups=defaultdict(list)
    with (root/"features.csv").open() as f:
        for r in csv.DictReader(f):
            rep=int(r["replicate"]);t=r["transport"];scenario=r["scenario"]
            expected="reference" if rep<=4 else "calibration" if rep<=7 else "test"
            assert r["split"]==expected
            for k in ("interval","invite","upstream_200","matched_ack","ack_deficit","passive_sent","passive_received",
                      "probe_sent","probe_on_time","probe_fail","kie_sent","kie_on_time","cu_delivered",
                      "primary_observer_valid","method_messages","cohort_release_s"):
                r[k]=int(r[k])
            for k in ["obs_ratio_"+m for m in METHODS]+["obs_method_dominance_ratio","obs_invite_ack_ratio"]:
                r[k]=float(r[k])
            assert r["upstream_200"]>=r["matched_ack"]>=0 and r["ack_deficit"]==r["upstream_200"]-r["matched_ack"]
            assert 0<=r["passive_received"]<=r["passive_sent"]
            assert r["probe_sent"]==5 and r["probe_fail"]==r["probe_sent"]-r["probe_on_time"]
            assert r["kie_sent"]==5 and 0<=r["kie_on_time"]<=5
            assert r["primary_observer_valid"]==1 and r["cohort_release_s"]==r["interval"]+3
            groups[(t,rep,scenario)].append(r)
    assert set(groups)=={(t,r,s) for t in ("udp","tcp") for r in range(1,11) for s in ("clean","jitter20","loss2")}
    for rr in groups.values():
        rr.sort(key=lambda r:r["interval"])
        assert [r["interval"] for r in rr]==list(range(96))
    return groups,hashlib.sha256(raw).hexdigest()
def report_vote(r):
    if not (r["primary_observer_valid"] and r["cu_delivered"] and r["method_messages"]>0):return False
    s=[r["obs_ratio_"+m] for m in METHODS]
    d=r["obs_method_dominance_ratio"];a=r["obs_invite_ack_ratio"]
    if not all(math.isfinite(x) for x in s+[d]):return False
    total=sum(s);largest=max(s);rem=max(.001,total-largest)
    rounding=.5*len(METHODS)*Q+1e-12
    bad_total=abs(total-1)>max(.012,rounding)
    bad_dom=abs(d*rem-largest)>.07*rem+max(.005,rounding)*(1+abs(d))
    ack=max(.001,s[1])
    bad_pair=math.isfinite(a) and abs(s[0]-a*ack)>.060*ack+(.5*Q+1e-6)*(1+abs(a))
    return bad_total or bad_dom or bad_pair
def observed_context(rr):
    probes=deque(maxlen=16);passive=deque(maxlen=8)
    for r in rr:
        valid=bool(r["primary_observer_valid"])
        if not valid:
            probes.clear();passive.clear()
            yield (False,0.,0.,0.);continue
        probes.append((r["probe_fail"],r["probe_sent"]))
        passive.append((r["passive_sent"]-r["passive_received"],r["passive_sent"]))
        fails=sum(x[0] for x in probes);sent=sum(x[1] for x in probes)
        pl=sum(x[0] for x in passive);pn=sum(x[1] for x in passive)
        # Round-trip failure fraction is a proxy, not a directional packet-loss probability.
        pf=(fails+.25)/(sent+.5)
        bf=(pl+.25)/(pn+.5)
        ready=r["probe_sent"]>0 and r["passive_sent"]>0 and r["upstream_200"]>0
        yield ready,pf,bf,sent
def fit_reference(groups,t):
    # Fit a two-variable bounded ridge regression on benign reference runs only.
    # No scenario label, attack label, or configured loss is passed into the model.
    X=[];Y=[];W=[]
    for key,rr in groups.items():
        if key[0]!=t or rr[0]["split"]!="reference":continue
        for r,(ready,pf,bf,sent) in zip(rr,observed_context(rr)):
            if not ready:continue
            n=r["upstream_200"];X.append([1.,pf,bf]);Y.append(r["ack_deficit"]/n);W.append(n)
    assert len(X)>=100
    mat=[[sum(w*x[i]*x[j] for x,w in zip(X,W))+(1. if i==j else 0.) for j in range(3)] for i in range(3)]
    vec=[sum(w*x[i]*y for x,y,w in zip(X,Y,W)) for i in range(3)]
    # Small deterministic Gaussian elimination; no external ML dependency.
    for i in range(3):
        q=max(range(i,3),key=lambda j:abs(mat[j][i]))
        mat[i],mat[q]=mat[q],mat[i];vec[i],vec[q]=vec[q],vec[i]
        z=mat[i][i];assert abs(z)>1e-12
        mat[i]=[x/z for x in mat[i]];vec[i]/=z
        for j in range(3):
            if j==i:continue
            z=mat[j][i];mat[j]=[x-z*y for x,y in zip(mat[j],mat[i])];vec[j]-=z*vec[i]
    return {"coefficients":vec,"reference_windows":len(X)}
def physical_scores(rr,ref):
    residual=[];available=[];scores=[]
    for r,(good,pf,bf,sent) in zip(rr,observed_context(rr)):
        if not r["primary_observer_valid"]:
            residual=[];available=[]
        n=r["upstream_200"]
        b=ref["coefficients"]
        expected=max(0.,min(.95,b[0]+b[1]*pf+b[2]*bf))
        # Uncertainty of the observed probe fraction enters the residual scale.
        variance=max(1.,n*expected*(1-expected)+n*n*b[1]**2*pf*(1-pf)/max(sent,1.))
        e=max(-4.,min(4.,(r["ack_deficit"]-n*expected)/math.sqrt(variance))) if good else 0.
        residual.append(e);available.append(good)
        candidates=[]
        if good:
            for w in WIDTHS:
                parts=[]
                for j in range(3):
                    hi=len(residual)-j*w;lo=hi-w
                    if lo<0:break
                    count=sum(available[lo:hi])
                    if count<.6*w:break
                    parts.append(sum(residual[lo:hi])/math.sqrt(count))
                if parts:
                    candidates.extend(max(0.,sum(parts[:k])/math.sqrt(k)) for k in range(1,len(parts)+1))
        scores.append((max(candidates,default=0.),good,bool(candidates)))
    return scores
def predict(rr,ref,threshold):
    coverage=deque(maxlen=32);physical_hits=deque(maxlen=5);report_hits=deque(maxlen=6)
    result=[]
    for r,(score,good,ready) in zip(rr,physical_scores(rr,ref)):
        valid=bool(r["primary_observer_valid"])
        if not valid:coverage.clear();physical_hits.clear();report_hits.clear()
        coverage.append(int(good))
        reliable=valid and good and ready and mean(list(coverage))>=.8 and score>threshold
        physical_hits.append(int(reliable))
        physical=bool(reliable and sum(physical_hits)>=3)
        vote=report_vote(r)
        report_hits.append(int(vote))
        report=bool(valid and sum(report_hits)>=2)
        result.append(dict(score=score,available=bool(valid and good and ready),physical=int(physical),
                           report=int(report),raw_report_vote=int(vote),alarm=int(physical or report),
                           observer_valid=int(valid),cu_delivered=int(r["cu_delivered"])))
    return result
def fixture(rr,case,key):
    # Never mutate the benign measurement corpus. The digest yields a stable
    # per-run seed, independent of calibration or detector output.
    rng=random.Random(int.from_bytes(hashlib.sha256(repr(key).encode()).digest()[:8],"big"))
    result=[]
    for original in rr:
        r=dict(original);active=START<=r["interval"]<STOP
        if active and case in PROPORTIONS:
            extra=sum(rng.random()<PROPORTIONS[case] for _ in range(r["matched_ack"]))
            r["matched_ack"]-=extra;r["ack_deficit"]+=extra
        if active and case in ("sum_corrupt","combined","missing_delivery","observer_outage"):
            r["obs_ratio_invite"]+=.15
        if active and case=="ratio_corrupt":r["obs_invite_ack_ratio"]+=1.
        if active and case=="consistent_false":
            for m,v in zip(METHODS,[.2,.2,.2,0,.4,0,0,0,0]):r["obs_ratio_"+m]=v
            r["obs_method_dominance_ratio"]=.667;r["obs_invite_ack_ratio"]=1.
        if active and case=="missing_delivery":r["cu_delivered"]=0
        if active and case=="observer_outage":r["primary_observer_valid"]=0
        result.append(r)
    return result
def write(name,items):
    with (out/name).open("w") as f:
        w=csv.DictWriter(f,fieldnames=list(items[0]));w.writeheader();w.writerows(items)
groups,digest=load()
refs={t:fit_reference(groups,t) for t in ("udp","tcp")}
thresholds={}
for t,ref in refs.items():
    # Worst independent benign calibration run, empirical 99th percentile.
    # Thresholds are frozen before evaluating any test fixture.
    runs=[]
    for key,rr in groups.items():
        if key[0]==t and rr[0]["split"]=="calibration":
            scores=[s for s,g,b in physical_scores(rr,ref) if g and b]
            assert scores
            runs.append(quantile(scores,.99))
    assert len(runs)==9
    thresholds[t]=max(1e-9,max(runs))
manifest={"source_run":SOURCE_RUN,"feature_sha256":digest,"model":"laboratory physical-channel adaptation + TICD report algebra",
          "reference_replicates":[1,2,3,4],"calibration_replicates":[5,6,7],"test_replicates":[8,9,10],
          "reference":refs,"thresholds":thresholds,"block_widths":WIDTHS,"coverage_min":.8,
          "calibration_rule":"worst benign calibration sequence empirical 99th percentile, strictly greater",
          "intervention_interval":[START,STOP],"physical_fixture_rates":PROPORTIONS,"policy_audit":"not available; disabled",
          "report_source":"offline fields derived from real captures; not authenticated payloads",
          "scope":"counterfactual replay, not live attacks or full dissertation TICD"}
(out/"manifest.json").write_text(json.dumps(manifest,indent=2))
records=[];episodes=[]
for key,rr in sorted(groups.items()):
    t,rep,scenario=key
    if rr[0]["split"]!="test":continue
    for case in CASES:
        modified=fixture(rr,case,key)
        predicted=predict(modified,refs[t],thresholds[t])
        # Every prefix must give the same outputs as that prefix of the full
        # run: this detects accidental future-window or label dependence.
        for n in (16,32,48,64,80):
            assert predict(modified[:n],refs[t],thresholds[t])==predicted[:n]
        hit=[];before=after=0
        for r,d in zip(modified,predicted):
            j=r["interval"];active=START<=j<STOP
            positive=int(active and case in ANOMALIES)
            if active and d["alarm"]:hit.append(j)
            if j<START:before+=d["alarm"]
            if j>=STOP:after+=d["alarm"]
            records.append(dict(transport=t,replicate=rep,scenario=scenario,case=case,interval=j,
                                intervention=int(active),label=positive,added_ack_deficit=r["ack_deficit"]-rr[j]["ack_deficit"],**d))
        episodes.append(dict(transport=t,replicate=rep,scenario=scenario,case=case,
                             active_windows=STOP-START,active_alarms=len(hit),
                             detected=int(bool(hit)),first_alarm_interval=hit[0] if hit else "",
                             delay_intervals=hit[0]-START if hit else "",pre_alarms=before,post_alarms=after))
assert len(records)==18*9*96 and len(episodes)==18*9
write("predictions.csv",records);write("episodes.csv",episodes)
summary={"complete":True,"test_sequences":18,"cases":len(CASES),"episodes":len(episodes),
         "windows":len(records),"thresholds":thresholds,"by_case":{},"honest_fpr":{}}
for t in ("udp","tcp"):
    honest=[x for x in records if x["transport"]==t and x["case"]=="honest"]
    summary["honest_fpr"][t]={"windows":len(honest),"alarms":sum(x["alarm"] for x in honest),
                             "fpr":sum(x["alarm"] for x in honest)/len(honest)}
    summary["by_case"][t]={}
    for case in CASES:
        e=[x for x in episodes if x["transport"]==t and x["case"]==case]
        z=[x for x in records if x["transport"]==t and x["case"]==case and x["intervention"]]
        summary["by_case"][t][case]={"episodes":len(e),"episodes_with_alarm":sum(x["detected"] for x in e),
            "intervention_windows":len(z),"alarm_windows":sum(x["alarm"] for x in z),
            "physical_windows":sum(x["physical"] for x in z),"report_windows":sum(x["report"] for x in z),
            "unavailable_observer_windows":sum(not x["observer_valid"] for x in z),
            "median_detection_delay_intervals":st.median([x["delay_intervals"] for x in e if x["detected"]]) if any(x["detected"] for x in e) else None,
            "pre_alarms":sum(x["pre_alarms"] for x in e),"post_alarms":sum(x["post_alarms"] for x in e)}
(out/"aggregate.json").write_text(json.dumps(summary,indent=2))
print(json.dumps(summary,indent=2))
