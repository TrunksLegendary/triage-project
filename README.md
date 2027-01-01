# LLM alert triage

A local model (through Ollama) reads security alerts, looks up the matching runbook, and decides whether each alert is a real threat. A second script compares its answers with the known correct ones, so you can see how far to trust it.

The alerts are synthetic. There's no company data in here.

## Setup

You need Python 3 and [Ollama](https://ollama.com/download) running locally.

```bash
ollama pull llama3.1:8b
ollama pull nomic-embed-text
pip install chromadb ollama
```

## Run it

```bash
python generate_alerts.py    # 32 labelled alerts, half real threats and half noise
python triage_pipeline.py    # asks the model about each one
python score_triage.py       # precision, recall, accuracy and F1
```

`data/alerts.jsonl` is already in the repo, so the first step is only needed if you want fresh timestamps or change the generator.

The first triage run also indexes the runbooks into a local Chroma database in `vectordb/`. If you edit a runbook, delete that folder so it gets indexed again.

## How it works

1. Each alert's rule name and message are embedded and matched to the closest runbook in `runbooks/`. There are four: failed logins, IAM changes, large outbound transfers and port scans.
2. The alert and that runbook go to the model. The correct answer is stripped out first.
3. The model replies in JSON with a classification, a priority, a summary, its reasoning and a next step.
4. Everything is saved to `output/triage_results.jsonl`, next to the correct answer.

## Something that went wrong

In an early run the model wrote a priority word like "critical" in the classification field for 12 of the 32 alerts. The JSON was valid, so nothing failed, and those alerts quietly dropped out of the scores.

Now the prompt keeps the two fields further apart, the pipeline checks the values and marks a bad one as `needs_more_info`, and the scorer counts anything it can't score.

## Limits

- 32 alerts from eight templates is a small, tidy test. Real alerts are messier, so don't read the scores as real-world accuracy.
- `needs_more_info` answers are left out of precision and recall. Check how many there are before you trust the other numbers.
- It uses a general model's judgement. Nothing here is trained on real traffic.
- Alert text goes straight into the prompt, and I haven't tested what happens if an attacker puts instructions in it.
