"""Train an offline SIP cause classifier from disjoint laboratory replicates."""
import csv
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

import joblib
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

METHODS = "invite ack bye register options cancel subscribe notify other".split()
FEATURES = ["ack_deficit_fraction", "probe_timeout_fraction", "kie_timeout_fraction",
            "bye_loss_fraction", "invite_unanswered_fraction", "report_sum_error",
            "invite_ack_ratio_error", "report_coverage"]
WIDTH = 16
LABELS = ["normal", "attack", "fault"]


def vector(rows):
    def total(field):
        return sum(float(row[field]) for row in rows)

    valid = [r for r in rows if int(r["cu_delivered"]) and int(r["method_messages"])]
    def avg(values):
        return sum(values) / max(1, len(valid))

    return [
        total("ack_deficit") / max(1, total("upstream_200")),
        total("probe_fail") / max(1, total("probe_sent")),
        1 - total("kie_on_time") / max(1, total("kie_sent")),
        1 - total("passive_received") / max(1, total("passive_sent")),
        1 - total("upstream_200") / max(1, total("invite")),
        avg(abs(sum(float(r["obs_ratio_" + m]) for m in METHODS) - 1) for r in valid),
        avg(abs(float(r["obs_ratio_invite"]) - float(r["obs_invite_ack_ratio"]) *
                max(.001, float(r["obs_ratio_ack"]))) for r in valid),
        len(valid) / len(rows),
    ]


def attack_replay(rows, case, rng):
    altered = [dict(r) for r in rows]
    severity = rng.uniform(.03, .18)
    for r in altered:
        if case == "ack_deficit":
            added = sum(rng.random() < severity for _ in range(int(r["matched_ack"])))
            r["ack_deficit"] = int(r["ack_deficit"]) + added
            r["matched_ack"] = int(r["matched_ack"]) - added
        elif case == "report_sum":
            r["obs_ratio_invite"] = float(r["obs_ratio_invite"]) + severity
        else:
            r["obs_invite_ack_ratio"] = float(r["obs_invite_ack_ratio"]) + severity * 5
    return altered


def dataset(folder, reps, length):
    path = Path(folder)
    assert json.loads((path / "aggregate.json").read_text())["complete"]
    groups = defaultdict(list)
    with (path / "features.csv").open() as f:
        for r in csv.DictReader(f):
            groups[int(r["replicate"]), r["transport"], r["scenario"]].append(r)
    assert set(groups) == {(i,t,s) for i in range(1,11) for t in ("udp","tcp")
                           for s in ("clean","jitter20","loss2")}
    x, y, meta = [], [], []
    for (rep, transport, scenario), rows in sorted(groups.items()):
        if rep not in reps:
            continue
        rows.sort(key=lambda r: int(r["interval"]))
        assert [int(r["interval"]) for r in rows] == list(range(length))
        for start in range(0, length, WIDTH):
            block = rows[start:start+WIDTH]
            cases = [scenario] if scenario != "clean" else ["clean","report_sum","report_ratio","ack_deficit"]
            for case in cases:
                label = "normal" if case == "clean" else "fault" if case == scenario else "attack"
                rng = random.Random(f"{rep}/{transport}/{case}/{start}")
                observed = attack_replay(block, case, rng) if label == "attack" else block
                x.append(vector(observed))
                y.append(label)
                meta.append((rep, transport, case, start))
    return x, y, meta


def main():
    out = Path("diagnosis")
    out.mkdir(exist_ok=True)
    train, labels, _ = dataset("reference", range(1,8), 96)
    model = RandomForestClassifier(n_estimators=200, min_samples_leaf=4, class_weight="balanced",
                                   n_jobs=2, random_state=42).fit(train, labels)
    joblib.dump(dict(model=model, features=FEATURES, width=WIDTH, sklearn=sklearn.__version__),
                out / "sip_cause.joblib")
    test, truth, meta = dataset("reference", range(8,11), 96)
    pred = model.predict(test)
    breakdown = defaultdict(Counter)
    with (out / "predictions.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["replicate","transport","case","start","truth","prediction"])
        for identity, actual, decision in zip(meta, truth, pred):
            w.writerow([*identity, actual, decision])
            breakdown[identity[2]][decision] += 1
    result = dict(training_windows=len(labels), test_windows=len(truth), labels=LABELS,
                  matrix=confusion_matrix(truth,pred,labels=LABELS).tolist(),
                  metrics=classification_report(truth,pred,output_dict=True,zero_division=0),
                  by_case=breakdown, features=FEATURES, window_seconds=WIDTH,
                  scope="Laboratory transport impairments; offline attack fixtures on clean captures; single cause per block.",
                  input_sha256={p:hashlib.sha256(Path(p,"features.csv").read_bytes()).hexdigest()
                                for p in ("reference",)})
    (out / "metrics.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
