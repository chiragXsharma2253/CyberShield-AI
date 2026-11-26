# AI Tools Contribution Log (Section 2.3)

Per **Section 2.3** of the *Prompt Engineering – Third Semester Final Project Guidelines*, at least **three different AI tools** were used with distinct, documented contributions:

| AI Tool | Primary Role in Project | Concrete Contributions |
| :--- | :--- | :--- |
| **1. Google Gemini** | Architecture, 5-Part Prompt Design & Live Chatbot Engine | - Helped structure the initial 5-part project prompt.<br>- Powers the primary `/api/chat`, `/api/scan-url`, `/api/analyze-email`, and `/api/analyze-ip` AI reasoning via `gemini-2.5-flash`.<br>- Refined defensive cybersecurity system prompt guardrails. |
| **2. ChatGPT** | Heuristic Rule Design & Test Case Generation | - Brainstormed phishing URL indicators (Punycode `xn--`, `@` obfuscation, risky TLDs, raw IP hostnames).<br>- Generated sample phishing email payloads and edge-case inputs for `tests/test_app.py`. |
| **3. Claude / Cursor** | Frontend Accessibility, Error Handling & Refactoring | - Reviewed `static/js/app.js` and `templates/index.html` for XSS-safe DOM rendering (`escapeHtml`) and ARIA tab accessibility.<br>- Helped refactor `.env` loading into a zero-dependency module (`services/env_loader.py`) and unify `AIServiceError` handling across providers. |
