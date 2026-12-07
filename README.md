# Phoenix.ai

Phoenix.ai is an AI-powered phishing and scam analysis web application built with Flask. It helps users check suspicious URLs, emails, and messages by combining rule-based detection, machine learning signals, retrieval-augmented context, caching, and LLM-generated explanations.

The app includes a ChatGPT-style chat interface with saved user chat history, verdict explanations, confidence scores, recommended actions, feedback collection, API access, rate limiting, dashboard views, and admin review tools.

## Key Features

- Analyze suspicious URLs, emails, and scam messages
- AI-generated safety explanations and recommended actions
- ChatGPT-style chat UI with saved conversation history
- Rule-based, ML, cache, and RAG-assisted detection pipeline
- User authentication and API key support
- Feedback and transparency metrics
- Admin dashboard for reviewing flagged submissions
- Webhook support for paid API workflows
- Rate limiting with user-friendly frontend handling

## AI chat and analysis integrations

- Set `GROQ_API_KEY` to enable natural-language answers for everyday questions, online-safety questions, and explanations of scan results. Without it, the app only provides a limited local fallback.
- Set `VIRUSTOTAL_API_KEY` to look up existing VirusTotal URL reports. Phoenix does not submit URLs that have no existing report. URLs that are queried are still sent to VirusTotal; avoid private links and URLs containing access tokens. VirusTotal's public API is restricted to non-commercial use; use an appropriate premium agreement for a commercial service.
- Set `GOOGLE_SAFE_BROWSING_API_KEY` to check URLs with Google's Safe Browsing v5 URL lookup. The URL is sent to Google, and positive results are cached for no more than 30 minutes. Safe Browsing is non-commercial only; revenue-generating services should use Google Web Risk or have a separate agreement.
- The Hugging Face phishing dataset is used only when training the local ML model. The default recommended config is `combined_reduced` because the full combined dataset is heavily URL-weighted.

To train with the Hugging Face dataset after installing `requirements.txt`:

```powershell
.\venv\Scripts\python.exe scripts\train_phishing_model.py --huggingface-split train --huggingface-config combined_reduced
```

The first run downloads the selected dataset. Add `--phishtank-url https://data.phishtank.com/data/online-valid.csv` only if you also want to merge PhishTank's phishing-only URLs. Training requires both benign and phishing examples and replaces the model artifact configured by `MODEL_ARTIFACT_PATH`.

The training command prints accuracy, precision, recall, and F1 on a random holdout split and saves the metrics beside the model. These are dataset-split metrics, not a guarantee of real-world or end-to-end chat-agent accuracy. Character n-grams use batched feature hashing to keep training memory bounded; model inputs are capped to the app's 10,000-character text limit.

The Hugging Face unauthenticated-request warning is informational unless downloads are rate-limited. Set `HF_TOKEN` locally if needed; never share the token. The training script prints dataset-loading and epoch progress.
