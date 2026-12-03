"""Run one control or primary-process crash/restart trial; isolated loopback only."""
import argparse,csv,json,random,secrets,signal,subprocess,sys,tempfile,time
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--replicate",type=int,required=True)
p.add_argument("--scenario",choices=("control","crash_restart"),required=True)
p.add_argument("--out",required=True)
a=p.parse_args()
out=Path(a.out).resolve();out.mkdir(parents=True,exist_ok=True)
DURATION=18;N=900
actors=[];files=[];timeline=[];errors=[]
start=end=crash=restart=None
def event(kind,**kw):
    d=dict(event=kind,ns=time.monotonic_ns(),wall_ns=time.time_ns(),**kw);timeline.append(d)
    print("FAILOVER_EVENT",json.dumps(d),flush=True);return d["ns"]
def launch(name,cmd):
    f=open(out/(name+".log"),"a");files.append(f)
    proc=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT,cwd=out)
    actors.append(proc);return proc
def read(name):
    f=out/(name+".jsonl")
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []
def await_ready(proc,role,count=1):
    limit=time.monotonic()+2
    while time.monotonic()<limit:
        if sum(x["event"]=="ready" for x in read(role))>=count:return
        if proc.poll() is not None:raise RuntimeError(role+" exited")
        time.sleep(.025)
    raise RuntimeError(role+" not ready")
def stats(name):
    with (out/(name+".csv")).open() as f:r=list(csv.DictReader(f,delimiter=";"))[-1]
    return int(r["SuccessfulCall(C)"]),int(r["FailedCall(C)"])
def until(t):
    time.sleep(max(0,(t-time.monotonic_ns())/1e9))
call_stats={}
try:
    with tempfile.TemporaryDirectory(prefix="sip-failover-") as tmp:
        key=Path(tmp)/"keys.json";key.write_text(json.dumps({1:secrets.token_hex(32),3:secrets.token_hex(32)}));key.chmod(0o600)
        uas=launch("uas",["sipp","-sn","uas","-i","127.0.0.3","-p","5070","-t","u1","-bind_local",
            "-nostdin","-m",str(N),"-timeout","35s","-trace_stat","-stf","uas.csv","-trace_err"])
        time.sleep(.8);assert uas.poll() is None
        start=time.monotonic_ns()+2_000_000_000;end=start+DURATION*1_000_000_000
        def agent(role):
            return launch(role,[sys.executable,str(Path(__file__).with_name("failover_agent.py").resolve()),
                         "--role",role,"--keys",str(key),"--out",str(out),"--start",str(start),"--end",str(end)])
        slave=agent("slave");await_ready(slave,"slave")
        primary=agent("primary");await_ready(primary,"primary")
        reserve=agent("reserve");await_ready(reserve,"reserve")
        until(start)
        uac=launch("uac",["sipp","127.0.0.2:5060","-sn","uac","-i","127.0.0.1","-p","5080",
            "-t","u1","-bind_local","-nostdin","-m",str(N),"-r","50","-rp","1000","-d","150",
            "-timeout","30s","-timeout_error","-trace_stat","-stf","uac.csv","-trace_err"])
        event("foreground_start")
        if a.scenario=="crash_restart":
            offset=random.Random(a.replicate).uniform(5,7)
            until(start+int(offset*1e9))
            assert primary.poll() is None and uac.poll() is None
            crash=time.monotonic_ns();primary.kill();primary.wait(timeout=2)
            event("primary_killed",fault_ns=crash)
            until(crash+4_000_000_000)
            restart=event("primary_restart")
            primary=agent("primary");await_ready(primary,"primary",2)
            event("primary_ready_again")
        for proc in (primary,reserve,slave):
            assert proc.wait(timeout=25)==0
        assert uac.wait(timeout=10)==0 and uas.wait(timeout=5)==0
        call_stats={"uac":stats("uac"),"uas":stats("uas")}
        assert call_stats["uac"]==call_stats["uas"]==(N,0),call_stats
except Exception as exc:
    errors.append(repr(exc))
finally:
    for proc in actors:
        if proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=2)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
    for f in files:f.close()
    (out/"timeline.json").write_text(json.dumps(timeline,indent=2))
    slave=read("slave");masters=read("primary")+read("reserve")
    decisions=[x for x in slave if x["event"]=="decision"]
    receives=[x for x in masters if x["event"]=="receive"]
    transfers=[x for x in slave if x["event"]=="transfer"]
    grants=sorted([x for x in receives if x["grant"]],key=lambda x:x["ns"])
    primary_grants=[x for x in grants if x["mid"]==1]
    reserve_grants=[x for x in grants if x["mid"]==3]
    reserve_denials=[x for x in receives if x["mid"]==3 and not x["grant"]]
    restarted_denials=[x for x in receives if x["mid"]==1 and not x["grant"] and restart is not None and x["ns"]>=restart]
    first_backup=reserve_grants[0]["ns"] if reserve_grants else None
    last_primary=primary_grants[-1]["ns"] if primary_grants else None
    failover=(first_backup-crash)/1e6 if first_backup is not None and crash is not None else None
    gap=(first_backup-last_primary)/1e6 if first_backup is not None and last_primary is not None else None
    errors.extend(x for x in slave+masters if x["event"] in ("error","timeout","unmatched"))
    def require(ok,label):
        if not ok:errors.append(label)
    require(len(primary_grants)>10 and len(reserve_denials)>10,"insufficient primary/standby observations")
    require(len({x["call_id"] for x in decisions})==len(decisions),"duplicate decision")
    byid={x["call_id"]:x for x in decisions}
    require(all(x["call_id"] in byid and all(x[k]==byid[x["call_id"]][k] for k in ("mid","cycle","grant","owner","epoch","request_header","response_header")) for x in receives),"master/slave decision mismatch")
    for mid in (1,3):
        cycles=[x["cycle"] for x in sorted([x for x in decisions if x["mid"]==mid],key=lambda x:x["ns"])]
        require(all(a<b for a,b in zip(cycles,cycles[1:])),"nonmonotonic accepted cycles")
    if a.scenario=="control":
        require(not transfers and not reserve_grants,"unexpected transfer")
        require(len(primary_grants)>=80,"insufficient primary grants")
    else:
        require(crash is not None and restart is not None,"fault/restart missing")
        require(len(transfers)==1 and transfers[0]["owner"]==3 and transfers[0]["epoch"]==2,"wrong transfer")
        require(failover is not None and 0<=failover<=1700,"failover deadline")
        require(len(restarted_denials)>=5,"restarted primary not fenced")
        if transfers:require(all(x["ns"]<transfers[0]["ns"] for x in decisions if x["mid"]==1 and x["grant"]),"stale primary granted after transfer")
        require(bool(reserve_grants) and reserve_grants[-1]["ns"]>=end-500_000_000 if end else False,"reserve not active at end")
    m=dict(replicate=a.replicate,scenario=a.scenario,passed=not errors,errors=errors,calls_expected=N,
           call_stats=call_stats,poll_ms=200,lease_ms=1000,start_ns=start,end_ns=end,crash_ns=crash,restart_ns=restart,
           transfers=len(transfers),primary_reports=len(primary_grants),reserve_reports=len(reserve_grants),
           reserve_denials=len(reserve_denials),restarted_primary_denials=len(restarted_denials),
           accepted_responses=len(receives),slave_decisions=len(decisions),failover_ms=failover,observation_gap_ms=gap)
    (out/"metrics.json").write_text(json.dumps(m,indent=2));print("FAILOVER_RESULT",json.dumps(m),flush=True)
    if errors:sys.exit(1)
