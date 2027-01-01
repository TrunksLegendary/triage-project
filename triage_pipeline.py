"""Ask a local model to triage each alert, using the closest runbook as context."""

import json
import os
import re
import chromadb
import ollama

CHAT_MODEL = "llama3.1:8b"
EMBED_MODEL = "nomic-embed-text"
RUNBOOK_DIR = "runbooks"
VECTORDB_DIR = "vectordb"
ALERTS_PATH = "data/alerts.jsonl"
OUTPUT_PATH = "output/triage_results.jsonl"

VALID_CLASSIFICATIONS = {"true_positive", "false_positive", "needs_more_info"}
VALID_PRIORITIES = {"low", "medium", "high", "critical"}


def load_runbooks(client):
    """Index the runbooks. They're short, so each one is stored whole."""
    collection = client.get_or_create_collection("runbooks")
    if collection.count() > 0:
        return collection

    for filename in os.listdir(RUNBOOK_DIR):
        if not filename.endswith(".md"):
            continue
        path = os.path.join(RUNBOOK_DIR, filename)
        with open(path) as f:
            text = f.read()
        embedding = ollama.embeddings(model=EMBED_MODEL, prompt=text)["embedding"]
        collection.add(
            ids=[filename],
            embeddings=[embedding],
            documents=[text],
            metadatas=[{"source": filename}],
        )
        print(f"  Indexed runbook: {filename}")
    return collection


def retrieve_runbook_context(collection, alert, n_results=1):
    """Find the runbook closest to this alert."""
    query_text = f"{alert['rule_name']}: {alert['raw_message']}"
    query_embedding = ollama.embeddings(model=EMBED_MODEL, prompt=query_text)["embedding"]
    results = collection.query(query_embeddings=[query_embedding], n_results=n_results)
    docs = results["documents"][0] if results["documents"] else []
    sources = [m["source"] for m in results["metadatas"][0]] if results["metadatas"] else []
    return "\n\n---\n\n".join(docs), sources


def build_prompt(alert, runbook_context):
    # don't show the model the answer
    alert_for_model = {
        k: v for k, v in alert.items()
        if k not in ("ground_truth", "ground_truth_reason")
    }

    # llama3.1:8b kept writing priority words like "critical" in the classification
    # field. Spelling out the difference and adding an example is meant to stop that.
    return f"""You are a security operations triage assistant. You are given a single
security alert and the most relevant internal runbook excerpt. Use the runbook
to inform your judgment, but rely on your own reasoning about the specific
details in the alert as well.

You must fill in TWO SEPARATE, UNRELATED fields. Do not mix them up:
  - "classification" answers: IS THIS A REAL THREAT? Allowed values ONLY:
        true_positive | false_positive | needs_more_info
  - "priority" answers: IF ESCALATED, HOW URGENT? Allowed values ONLY:
        low | medium | high | critical
  These are independent questions. "critical", "high", "medium", "low" and
  "high_priority" are NEVER valid values for "classification" -- if you
  find yourself about to write one of those into "classification", you have
  made an error; put it in "priority" instead.

Respond with ONLY a JSON object, no other text, no markdown fences, in exactly
this shape:
{{
  "classification": "true_positive" | "false_positive" | "needs_more_info",
  "priority": "low" | "medium" | "high" | "critical",
  "summary": "one or two plain-language sentences a human analyst can read in 5 seconds",
  "reasoning": "the specific indicators in the alert that drove your classification",
  "suggested_next_step": "one concrete investigative action to take next"
}}

Worked example (for a different, unrelated alert):
{{
  "classification": "false_positive",
  "priority": "low",
  "summary": "Routine backup job, matches expected schedule and destination.",
  "reasoning": "Known service account, documented destination, scheduled window.",
  "suggested_next_step": "No action needed; log and close."
}}

RELEVANT RUNBOOK EXCERPT:
{runbook_context}

ALERT:
{json.dumps(alert_for_model, indent=2)}
"""


def parse_model_json(raw_text):
    """Pull the JSON out of the reply, which sometimes has markdown or extra text around it."""
    cleaned = raw_text.strip()
    cleaned = re.sub(r"^```(?:json)?", "", cleaned).strip()
    cleaned = re.sub(r"```$", "", cleaned).strip()
    match = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if match:
        cleaned = match.group(0)
    return json.loads(cleaned)


def normalize_and_validate(parsed):
    """Check the model used allowed values, and mark a bad classification as needs_more_info.

    Returns the answer and a note saying what was wrong, or None if it was fine.
    """
    classification = parsed.get("classification")
    priority = parsed.get("priority")
    schema_note = None

    if classification not in VALID_CLASSIFICATIONS:
        if classification in VALID_PRIORITIES and (priority is None or priority not in VALID_PRIORITIES):
            # it put the priority in the wrong field, so keep it as the priority
            schema_note = f"swapped fields: classification={classification!r}, priority={priority!r}"
            parsed["priority"] = classification
            parsed["classification"] = "needs_more_info"
        else:
            schema_note = f"invalid classification value: {classification!r}"
            parsed["classification"] = "needs_more_info"

    if parsed.get("priority") not in VALID_PRIORITIES:
        if schema_note is None:
            schema_note = f"invalid priority value: {priority!r}"
        parsed.setdefault("priority", None)

    return parsed, schema_note


def run_triage():
    os.makedirs("output", exist_ok=True)
    os.makedirs(VECTORDB_DIR, exist_ok=True)

    client = chromadb.PersistentClient(path=VECTORDB_DIR)
    print("Loading runbooks into vector store...")
    collection = load_runbooks(client)

    with open(ALERTS_PATH) as f:
        alerts = [json.loads(line) for line in f if line.strip()]

    print(f"\nTriaging {len(alerts)} alerts...\n")
    results = []
    schema_corrections = 0
    for i, alert in enumerate(alerts, 1):
        runbook_context, sources = retrieve_runbook_context(collection, alert)
        prompt = build_prompt(alert, runbook_context)

        response = ollama.generate(model=CHAT_MODEL, prompt=prompt, options={"temperature": 0.1})
        raw_text = response["response"]

        schema_note = None
        try:
            parsed = parse_model_json(raw_text)
            parsed, schema_note = normalize_and_validate(parsed)
            error = None
        except (json.JSONDecodeError, AttributeError) as e:
            parsed = {}
            error = f"Failed to parse model output: {e}"

        if schema_note:
            schema_corrections += 1

        result = {
            "alert_id": alert["alert_id"],
            "rule_name": alert["rule_name"],
            "runbook_sources_used": sources,
            "model_classification": parsed.get("classification"),
            "model_priority": parsed.get("priority"),
            "model_summary": parsed.get("summary"),
            "model_reasoning": parsed.get("reasoning"),
            "model_suggested_next_step": parsed.get("suggested_next_step"),
            "ground_truth": alert["ground_truth"],
            "ground_truth_reason": alert["ground_truth_reason"],
            "parse_error": error,
            "schema_note": schema_note,
            "raw_model_output": raw_text if (error or schema_note) else None,
        }
        results.append(result)

        status = "OK" if not error and not schema_note else ("PARSE ERROR" if error else "SCHEMA FIXED")
        print(f"[{i}/{len(alerts)}] {alert['alert_id']} ({alert['rule_name']}) -> "
              f"{parsed.get('classification', 'N/A')} / {parsed.get('priority', 'N/A')} [{status}]")

    with open(OUTPUT_PATH, "w") as f:
        for r in results:
            f.write(json.dumps(r) + "\n")

    print(f"\nDone. Results written to {OUTPUT_PATH}")
    print(f"Schema corrections applied: {schema_corrections}/{len(alerts)}")
    print("Run 'python score_triage.py' to compare against ground truth.")


if __name__ == "__main__":
    run_triage()
