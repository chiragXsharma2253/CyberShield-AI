# Viva & Project Evaluation Guide (Section 3)

Quick reference covering all **14 evaluation points** in Section 3 of the Final Project Guidelines:

1. **Complete working of the website:**
   - The user interacts with the browser UI (`templates/index.html` + `static/js/app.js`).
   - Requests are sent via `fetch()` to Flask REST endpoints in `app.py`.
   - `app.py` validates inputs, runs deterministic heuristics (`services/threat_intel.py`), optionally queries VirusTotal/AbuseIPDB, and calls the AI model (`services/ai_service.py`) using keys loaded from `.env` (`services/env_loader.py`).

2. **Purpose and functionality of major features:**
   - **AI Security Chatbot (`/api/chat`):** Multi-turn defensive cybersecurity assistant with conversation history and provider fallback.
   - **URL Scanner (`/api/scan-url`):** Detects HTTP, raw IP hostnames, Punycode, risky TLDs, `@` redirects, phishing keywords, plus optional VirusTotal v3 lookup and AI verdict.
   - **Email/SMS Analyzer (`/api/analyze-email`):** Flags urgency phrases, credential requests, embedded links, and provides AI social-engineering analysis.
   - **Password Auditor (`/api/check-password`):** Computes pool entropy (bits), crack-time estimate, and checks against weak patterns without storing passwords.
   - **IP & Log Inspector (`/api/analyze-ip`):** Validates IPv4/IPv6, queries AbuseIPDB v2 (if configured), and provides AI SOC guidance.

3. **Three AI tools used:** See `docs/AI_TOOLS_CONTRIBUTION.md` (Google Gemini, ChatGPT, Claude/Cursor).
4. **Five parts of the initial prompt:** Role, Task, Context, Constraints, Output Format — documented in `docs/PROMPT_ENGINEERING.md`.
5. **Prompt engineering techniques applied:** Role-based, Context-based, Structured, Step-by-step/Chain prompting, Constraint-based, and Reverse prompting.
6. **How prompts were improved:** Documented with initial vs. refined prompts in `docs/PROMPT_ENGINEERING.md`.
7. **How the chatbot works & AI API integration:**
   - Frontend sends `{ message, history, provider }` to `POST /api/chat`.
   - Backend validates length (`<= 4000` chars), prepends `CYBERSHIELD_SYSTEM_PROMPT`, and calls Gemini (`generativelanguage.googleapis.com`), Groq (`api.groq.com`), or OpenAI (`api.openai.com`) via HTTPS `requests.post`.
   - Errors (missing key, HTTP 401/403/429, timeout) are caught by `AIServiceError` and returned as clean JSON error messages.
8. **Technologies & tools used:** Python 3, Flask, Requests, HTML5, CSS3, Vanilla JavaScript, REST APIs (Gemini, Groq, OpenAI, VirusTotal, AbuseIPDB), Git/GitHub, Vercel.
9. **Errors & challenges encountered and resolved:**
   - *Challenge 1: Keeping API keys out of frontend & GitHub.* Solved by routing all API calls through Flask backend, loading `.env` server-side, and adding `.env` to `.gitignore`.
   - *Challenge 2: Handling missing or rate-limited API keys.* Solved by implementing `AI_PROVIDER=auto` fallback order (`gemini -> groq -> openai`), `/api/test-keys` live diagnostics, and clear `AIServiceError` messages.
   - *Challenge 3: Preventing XSS when rendering AI/URL outputs.* Solved by escaping all dynamic strings with `escapeHtml()` in `static/js/app.js`.
