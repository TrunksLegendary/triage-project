"""Compare the model's answers with the correct ones and list every disagreement."""

import json

RESULTS_PATH = "output/triage_results.jsonl"
VALID_CLASSIFICATIONS = {"true_positive", "false_positive", "needs_more_info"}


def load_results():
    with open(RESULTS_PATH) as f:
        return [json.loads(line) for line in f if line.strip()]


def score(results):
    # "needs_more_info" isn't right or wrong, so it's counted separately
    tp = fp = tn = fn = ambiguous = parse_failures = schema_invalid = 0

    disagreements = []
    schema_invalid_rows = []

    for r in results:
        if r["parse_error"]:
            parse_failures += 1
            continue

        truth = r["ground_truth"]
        pred = r["model_classification"]

        if pred not in VALID_CLASSIFICATIONS:
            # Valid JSON with a value that isn't allowed, such as "critical".
            # Count it, or it silently drops out of the scores.
            schema_invalid += 1
            schema_invalid_rows.append(r)
            continue

        if pred == "needs_more_info":
            ambiguous += 1
            continue

        if truth == "true_positive" and pred == "true_positive":
            tp += 1
        elif truth == "true_positive" and pred == "false_positive":
            fn += 1
            disagreements.append(r)
        elif truth == "false_positive" and pred == "false_positive":
            tn += 1
        elif truth == "false_positive" and pred == "true_positive":
            fp += 1
            disagreements.append(r)

    total_scored = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) > 0 else float("nan")
    recall = tp / (tp + fn) if (tp + fn) > 0 else float("nan")
    accuracy = (tp + tn) / total_scored if total_scored > 0 else float("nan")
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) > 0 and not (precision != precision) else float("nan"))

    print("=" * 60)
    print("TRIAGE SCORING RESULTS")
    print("=" * 60)
    print(f"Total alerts:              {len(results)}")
    print(f"Parse failures:            {parse_failures}")
    print(f"Schema-invalid (bad enum): {schema_invalid}")
    print(f"Flagged 'needs more info': {ambiguous}")
    print(f"Scored (TP/FP/TN/FN):      {total_scored}")
    print()
    print(f"True Positives  (correctly caught real threats): {tp}")
    print(f"True Negatives  (correctly dismissed noise):      {tn}")
    print(f"False Positives (model over-alerted on noise):    {fp}")
    print(f"False Negatives (model missed a real threat):     {fn}")
    print()
    print(f"Precision: {precision:.2%}  (of alerts flagged as real threats, % that were)")
    print(f"Recall:    {recall:.2%}  (of real threats, % the model correctly flagged)")
    print(f"Accuracy:  {accuracy:.2%}  (overall agreement with ground truth)")
    print(f"F1 score:  {f1:.2%}")
    print()

    if schema_invalid_rows:
        print("=" * 60)
        print(f"SCHEMA-INVALID CLASSIFICATIONS ({len(schema_invalid_rows)}) - "
              "valid JSON, but 'classification' wasn't one of the 3 allowed values")
        print("=" * 60)
        for d in schema_invalid_rows:
            print(f"\nAlert: {d['alert_id']} ({d['rule_name']})")
            print(f"  Ground truth:         {d['ground_truth']}")
            print(f"  model_classification: {d['model_classification']!r}")
            print(f"  model_priority:       {d['model_priority']!r}")

    if disagreements:
        print("=" * 60)
        print(f"DISAGREEMENTS ({len(disagreements)})")
        print("=" * 60)
        for d in disagreements:
            print(f"\nAlert: {d['alert_id']} ({d['rule_name']})")
            print(f"  Ground truth: {d['ground_truth']}  ({d['ground_truth_reason']})")
            print(f"  Model said:   {d['model_classification']} / {d['model_priority']}")
            print(f"  Model reasoning: {d['model_reasoning']}")
    else:
        print("No disagreements. (With a small synthetic dataset, sanity-check that this")
        print("isn't because the model is defaulting to one answer for everything.)")


if __name__ == "__main__":
    results = load_results()
    score(results)
