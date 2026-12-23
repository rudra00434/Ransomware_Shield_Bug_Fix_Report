# Ransomware Shield: Bug Fix Report

**Repo:** rudra00434/Ransomware_Shield at commit `0bff5f5`
**Date:** 24 December 2026
**Goal:** turn the project into a working malware triage tool. No rewrite is needed.

**Severity:** P0 = broken or misleading today · P1 = security · P2 = correctness · P3 = cleanup

**How this was checked:** code reading, plus isolated runs of the static analyzer, current model, scoring block, beaconing function and `thrember` feature extraction. The full app and the Docker setup were not run, and no real malware was used.

Work on a branch: `git checkout -b fix/triage-v2`

---

## Step 1: Make it install and run

| ID | Sev | File | Problem | Fix |
|----|-----|------|---------|-----|
| B01 | P0 | `backend/ai_engine/views.py` (2 places), `ai_engine/consumers.py`, `ai_engine/llm/threat_explainer.py` | `llama-3.1-8b-instant` was shut down by Groq on 16 Aug 2026 for free and developer accounts | Use `openai/gpt-oss-20b`, set once as `GROQ_MODEL` in settings |
| B02 | P0 | `docker-compose.yml` | Builds from Dockerfiles that don't exist | Add `backend/Dockerfile` and `frontend/Dockerfile` |
| B03 | P0 | `backend/config/settings.py` | Compose passes Postgres variables and `REDIS_URL`; settings use SQLite, `CELERY_BROKER_URL` and `REDIS_HOST` | Read `DB_*` and `REDIS_URL` for the database, Celery and Channels |
| B04 | P0 | `backend/requirements.txt` | `python-magic-bin` has no Linux build | Use `python-magic` and install `libmagic1` |
| B05 | P0 | `.gitignore`, `backend/yara_rules/` | Rules folder is ignored, so a fresh clone has no YARA rules | Remove the ignore line and commit a licensed rule set (YARA-Forge or signature-base) |

`backend/Dockerfile` (untested starting point):

```dockerfile
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    git gcc libc6-dev pkg-config libcairo2-dev libmagic1 libgomp1 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
```

`frontend/Dockerfile` (untested):

```dockerfile
FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
```

Also run `python manage.py migrate` before the backend starts, and set `ALLOWED_HOSTS`.

**Done when:** `docker compose up --build` works on a fresh clone and a scan completes.

---

## Step 2: Replace the detector

| ID | Sev | File | Problem | Fix |
|----|-----|------|---------|-----|
| B06 | P0 | `ai_engine/ml/train_model.py`, `ml_models/malware_classifier.pkl` | Trained entirely on generated data | Delete both |
| B07 | P0 | `ai_engine/ml/classifier.py`, `feature_extractor.py` | Built around the synthetic model | Replace with an EMBER2024 wrapper |
| B08 | P0 | `scanner/tasks.py` | Hand-picked weights; max 0.65 without YARA or VirusTotal, so CRITICAL is unreachable | Use the verdict rules below |
| B09 | P0 | `scanner/tasks.py` | `ScanResult` is created first with default `CLEAN`, so a failed scan leaves a "clean" result | Create the result only after analysis succeeds |
| B10 | P2 | `scanner/tasks.py`, `engines/vt_client.py`, `engines/yara_engine.py` | A skipped or failed engine counts as no detection | Record "not run"; if nothing could judge the file, show "Not analysed" |
| B11 | P2 | `scanner/engines/static_analyzer.py` | Words like "wallet" or "encrypt" raise the score; signature is checked for presence only | Show strings as evidence only; label it "signature present, not verified" |

**Dependencies.** These pins made `thrember` install and extract features on Python 3.12 with your current requirements:

```text
signify==0.8.1
oscrypto @ git+https://github.com/wbond/oscrypto.git@1547f535001ba568b239b8797465536759c742a3
thrember @ git+https://github.com/FutureComputing4AI/EMBER2024.git@0ef753e81d98bf209f71b03cd331dfc190b5b54d
```

Without them, the import crashes (newer `signify` renamed a class, and released `oscrypto` fails to detect this OpenSSL version).

**Model.** Download with `thrember.download_models(dir)`, pick the PE model and point `EMBER_MODEL_PATH` at it. The download and prediction were not tested here.

New `classifier.py`:

```python
import os
from functools import lru_cache

import lightgbm as lgb
from thrember.model import predict_sample


@lru_cache(maxsize=1)
def _model():
    return lgb.Booster(model_file=os.environ["EMBER_MODEL_PATH"])


def score_pe(path):
    """Return a 0-1 malware score, or None if the file is not a PE."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] != b"MZ":
        return None
    return predict_sample(_model(), data)
```

Verdict rules for `tasks.py`. The existing level names are kept, so no database change is needed:

```python
def decide(vt_hits, trusted_yara_hit, ml_score, ml_threshold, vt_known):
    if vt_hits >= 5 or trusted_yara_hit:
        return "CRITICAL"   # show as "Malicious"
    if vt_hits > 0 or (ml_score is not None and ml_score >= ml_threshold):
        return "MEDIUM"     # show as "Suspicious"
    if ml_score is None and not vt_known:
        return None         # show as "Not analysed"
    return "CLEAN"          # show as "No threat found"
```

The limit of 5 VirusTotal engines is a starting choice. Set `ml_threshold` from the EMBER2024 test set at a 1% false positive rate. Handle the `None` case in the model, serializer and UI (this one does need a small migration).

Update labels in `frontend/src/pages/Scanner.jsx`, `Dashboard.jsx`, `components/dashboard/ThreatChart.jsx`, `backend/dashboard/views.py` and `reports/templates/reports/pdf_template.html`.

**Done when:** a known-benign program, a text file and a forced engine failure each give an honest result.

---

## Step 3: Lock down access

| ID | Sev | File | Problem | Fix |
|----|-----|------|---------|-----|
| B12 | P1 | `scanner/views.py`, `reports/views.py`, `dashboard/views.py`, `ai_engine/views.py` | `AllowAny` everywhere | `IsAuthenticated`, and filter by `request.user` |
| B13 | P1 | `scanner/models.py`, `scanner/urls.py`, `reports/urls.py` | Sequential IDs expose other scans | Add a `public_id` UUID (add, fill existing rows, then make unique) |
| B14 | P1 | `scanner/views.py` | Deduplication can return another user's job and stale verdicts | Filter by user and detector version |
| B15 | P1 | `ai_engine/consumers.py` | Anyone can read the server's connections and usernames | Require a valid token and `is_staff` |
| B16 | P1 | `alerts/consumers.py`, `scanner/engines/honeyfile_monitor.py` | All anonymous clients get alerts with file paths | Authenticate; send honeyfile alerts to a staff group. Change both files together or alerts stop arriving |
| B17 | P1 | `config/settings.py` | `DEBUG=True` default, public fallback secret key, open CORS | Default `DEBUG` to False, require a new `SECRET_KEY`, list allowed origins |
| B18 | P1 | `config/settings.py`, `frontend/src/services/api.js` | Rotated refresh tokens are not blacklisted or saved | Add the `token_blacklist` app, migrate, and store the new refresh token |
| B19 | P1 | `ai_engine/llm/threat_explainer.py` | File-derived text goes straight into the prompt | Send only selected fields, marked as untrusted data |

Frontend changes required by these fixes:

- `pages/Dashboard.jsx` calls plain `axios` without a token. Use the shared `api` client.
- `pages/Scanner.jsx` opens the PDF with `window.open`, which sends no token. Fetch it through `api` as a blob.
- `components/common/AlertsContext.jsx` and `pages/NetworkAnalysis.jsx` must send the token as the first socket message.

**Done when:** user B gets 404 for user A's job and report, and anonymous sockets are rejected.

---

## Step 4: Fix monitoring bugs

| ID | Sev | File | Problem | Fix |
|----|-----|------|---------|-----|
| B20 | P2 | `ai_engine/consumers.py` | One long-lived connection triggers a HIGH beaconing alert | Record only new connections (below) |
| B21 | P2 | `ai_engine/consumers.py` | ARP check parses only Windows output; one MAC with several IPs can be normal | Parse per OS; word it as a warning, not a confirmed attack |
| B22 | P2 | `ai_engine/consumers.py` | Calls the LLM every 5 seconds | Call only when risky connections change |
| B23 | P2 | `ai_engine/threat_feeds.py` | 8443 is both "normal" and "C2"; `rstrip('.exe')` strips characters, not a suffix | Fix the port lists; use `removesuffix` |
| B24 | P2 | `scanner/engines/honeyfile_monitor.py` | Entropy baseline is computed before the decoys exist | Compute it after `setup_decoys()` |
| B25 | P2 | `scanner/engines/honeyfile_monitor.py` | 10-second cooldown is shared by all files | Apply the cooldown per file |

For B20, run this on the full connection list, before it is cut to 30. Initialise `self.prev_conns = set()` in `connect` and on `start`:

```python
current = {
    (c["local_address"], c["remote_ip"], c["remote_port"])
    for c in connections
    if c["status"] == "ESTABLISHED" and c["remote_ip"]
    and not is_private_ip(c["remote_ip"])
}
for _, ip, _ in current - self.prev_conns:
    self.connection_history[ip].append(time.time())
self.prev_conns = current
```

---

## Step 5: Test, clean up, document

| ID | Sev | File | Problem | Fix |
|----|-----|------|---------|-----|
| B26 | P2 | `*/tests.py` | No tests | Test verdicts, failed scans, ownership and beaconing |
| B27 | P3 | `backend/dummy.txt`, `test_login.py`, `package.json`, `package-lock.json` | Stray files | Delete |
| B28 | P0 | `README.md`, `docs/index.html` | Check for claims the code doesn't support (the README cites 99.96% precision and endpoint protection) | Describe it as a triage tool and publish your own measured results |

---

## File checklist

**Replace:** `ai_engine/ml/classifier.py`

**Delete:** `ai_engine/ml/train_model.py`, `feature_extractor.py`, `ml_models/malware_classifier.pkl`, the four stray files in B27

**Add:** `backend/Dockerfile`, `frontend/Dockerfile`, `backend/yara_rules/`, new migrations

**Modify (backend):**
- `requirements.txt`, `config/settings.py`
- `scanner/`: `tasks.py`, `views.py`, `models.py`, `serializers.py`, `urls.py`, `tests.py`
- `scanner/engines/`: `static_analyzer.py`, `vt_client.py`, `yara_engine.py`, `honeyfile_monitor.py`
- `ai_engine/`: `views.py`, `consumers.py`, `threat_feeds.py`, `llm/threat_explainer.py`
- `alerts/consumers.py`, `dashboard/views.py`
- `reports/`: `views.py`, `urls.py`, `templates/reports/pdf_template.html`

**Modify (frontend and root):**
- `src/services/api.js`
- `src/pages/`: `Scanner.jsx`, `Dashboard.jsx`, `NetworkAnalysis.jsx`
- `src/components/`: `common/AlertsContext.jsx`, `dashboard/ThreatChart.jsx`
- `docker-compose.yml`, `.gitignore`, `README.md`, `docs/index.html`

Backend paths above are relative to `backend/`, and `src/` paths to `frontend/`.
