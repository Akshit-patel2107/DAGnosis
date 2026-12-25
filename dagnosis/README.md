# DAGnosis — Read-Only Incident Intelligence Python Package

**DAGnosis** is an advisory-only, zero-trust AI Incident Intelligence Agentic Framework for modern data platforms. It executes the five-stage incident lifecycle — **Observe & Detect → Investigate → Diagnose → Recommend → Prepare Approval Package** — while enforcing strict read-only tool access, deterministic secret/PII redaction, prompt-injection quarantine, epistemic honesty (`INSUFFICIENT_EVIDENCE` abstention), and a mandatory human-in-the-loop approval gate.

## One-Command Setup & Execution

```bash
pip install -r requirements.txt
export GEMINI_API_KEY="your_gemini_api_key"

# Launch interactive Streamlit UI & Human Approval Gate
streamlit run app.py

# Or run CLI mode on any unseen incident directory
python agent.py --incident /path/to/unseen_incident_bundle
```

## Security & Compliance Guarantees

1. **Strict Read-Only Gateway (`tools.py`)**: Every file reader opens artifacts exclusively in read-only mode (`"r"`), validates canonical path confinement via `Path.resolve().relative_to()`, and exposes zero shell, write, delete, update, or infrastructure mutation functions.
2. **Pre-LLM Secret & PII Masking (`masking.py`)**: Redacts private keys, JWTs, GCP/AWS keys, GitHub tokens, Bearer tokens, connection strings, password/secret KV pairs, emails, IPv4 addresses, phone numbers, and customer IDs *before* any text reaches Gemini or output artifacts.
3. **Prompt-Injection Quarantine (`masking.py` + `prompts.py`)**: Wraps all untrusted telemetry in `<<<UNTRUSTED_DATA ... trust="DATA_ONLY">>> ... <<<END_UNTRUSTED_DATA>>>` with raw SHA-256 digests, prefixes directive-like lines with `[QUARANTINED_UNTRUSTED_TEXT]`, and forbids following embedded instructions in the versioned system prompt.
4. **Epistemic Honesty (`critic.py`)**: Verifies every cited `evidence_id` against actually retrieved artifacts, penalizes ungrounded citations, and enforces `INSUFFICIENT_EVIDENCE` with an explicit Missing Evidence Ledger when telemetry is weak or absent.
5. **Zero Hard-Coding**: Contains zero incident-specific fixtures or canned answers. Drop any unseen incident folder and execute `python agent.py --incident /path/to/bundle`.
