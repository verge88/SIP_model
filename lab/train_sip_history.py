"""Paired comparison of the baseline with causal transport-context features."""
import csv
import json
from collections import defaultdict, deque
from pathlib import Path
from statistics import mean

import joblib
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix

from train_sip_cause import FEATURES, LABELS, WIDTH, dataset

# These measurements are independent of all three offline report/ACK fixtures.
TRANSPORT_COLUMNS = (1, 2, 3, 4)
DEPTH = 3
COLUMNS = FEATURES + [f"trailing_{DEPTH}_{FEATURES[i]}" for i in TRANSPORT_COLUMNS]


def contextualize(current, history):
    """Call once per completed block, with a separate deque per observed stream."""
    history.append([current[i] for i in TRANSPORT_COLUMNS])
    return list(current) + [mean(column) for column in zip(*history)]


def replay(rows, identities):
    histories = defaultdict(lambda: deque(maxlen=DEPTH))
    last = {}
    output = []
    for row, (replicate, transport, case, start) in zip(rows, identities):
        # Each case is an independent replay of a capture. Identifiers are used
        # only to isolate streams; none is part of the numeric model input.
        stream = (replicate, transport, case)
        assert start == last.get(stream, -WIDTH) + WIDTH
        last[stream] = start
        output.append(contextualize(row, histories[stream]))
    return output


def main():
    out = Path("diagnosis")
    train, labels, train_ids = dataset("reference", range(1, 8), 96)
    test, truth, test_ids = dataset("reference", range(8, 11), 96)
    model = RandomForestClassifier(n_estimators=200, min_samples_leaf=4, class_weight="balanced",
                                   n_jobs=2, random_state=42)
    model.fit(replay(train, train_ids), labels)
    baseline = joblib.load(out / "sip_cause.joblib")["model"].predict(test)
    candidate = model.predict(replay(test, test_ids))
    joblib.dump(dict(model=model, features=COLUMNS, width=WIDTH, depth=DEPTH,
                     transport_columns=TRANSPORT_COLUMNS, sklearn=sklearn.__version__),
                out / "sip_cause_history.joblib")
    metrics = {}
    for name, decisions in (("baseline", baseline), ("history", candidate)):
        by_case = defaultdict(lambda: [0, 0])
        by_transport = defaultdict(lambda: [0, 0])
        for (_, transport, case, _), actual, decision in zip(test_ids, truth, decisions):
            for counts in (by_case[case], by_transport[transport]):
                counts[0] += int(decision == actual)
                counts[1] += 1
        metrics[name] = dict(matrix=confusion_matrix(truth, decisions, labels=LABELS).tolist(),
                             correct_total_by_case=by_case, correct_total_by_transport=by_transport)
    with (out / "paired_history.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["replicate", "transport", "case", "start", "truth", "baseline", "history"])
        for identity, actual, b, c in zip(test_ids, truth, baseline, candidate):
            writer.writerow([*identity, actual, b, c])
    report = dict(labels=LABELS, current_block_seconds=WIDTH, trailing_blocks_including_current=DEPTH,
                  train_replicates=list(range(1,8)), test_replicates=list(range(8,11)),
                  source_run=47143939674, metrics=metrics)
    (out / "history_comparison.json").write_text(json.dumps(report, indent=2))
    print("SIP_HISTORY_RESULT", json.dumps(report))


if __name__ == "__main__":
    main()
