# CyberShield AI 🛡️

An AI-powered **Cybersecurity Threat Intelligence & Protection Platform** built for the **Prompt Engineering – Third Semester Final Project**.

## Project Description & Objectives
Phishing links, social engineering messages, and weak credentials remain the leading causes of security breaches. **CyberShield AI** helps students, developers, and everyday users detect threats in real time by combining deterministic security heuristics, live threat-intelligence APIs, and an interactive AI Security Chatbot.

### Key Features
1. **CyberShield AI Chatbot (`/api/chat`)** — Live multi-turn cybersecurity assistant powered by Google Gemini, Groq, or OpenAI with automatic fallback and error handling.
2. **URL & Phishing Scanner (`/api/scan-url`)** — Checks URL structure, raw IP hostnames, Punycode (`xn--`), risky TLDs, phishing keywords, optional **VirusTotal v3** lookup, and AI verdict.
3. **Email / SMS Threat Analyzer (`/api/analyze-email`)** — Detects urgency tactics, credential-harvesting keywords, embedded links, and AI social-engineering assessment.
4. **Password Strength Auditor (`/api/check-password`)** — Computes entropy (bits), offline crack-time estimates, and common weakness checks (passwords are never logged or stored).
5. **IP & Security Log Inspector (`/api/analyze-ip`)** — Validates IPv4/IPv6, queries **AbuseIPDB v2** (when configured), and provides AI SOC remediation guidance.
6. **API Key Diagnostics Modal (`/api/health`, `/api/test-keys`)** — Safely verifies `.env` and session API keys with one click without exposing secrets.

---

## Technologies & AI Tools Used
- **Backend:** Python 3, Flask, Requests
- **Frontend:** HTML5, CSS3, Vanilla JavaScript
- **APIs Integrated:** Google Gemini API, Groq API, OpenAI API, VirusTotal API v3, AbuseIPDB API v2
- **AI Development Tools Used:** Google Gemini, ChatGPT, Claude / Cursor (see [docs/AI_TOOLS_CONTRIBUTION.md](docs/AI_TOOLS_CONTRIBUTION.md))
- **Prompt Engineering Documentation:** [docs/PROMPT_ENGINEERING.md](docs/PROMPT_ENGINEERING.md)
- **Viva Preparation Guide:** [docs/VIVA_GUIDE.md](docs/VIVA_GUIDE.md)

---

## Setup & Running Locally

1. **Navigate to the project folder:**
   ```bash
   cd CyberShield-AI
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure API Keys (Never commit `.env` to GitHub!):**
   Copy `.env.example` to `.env` and add at least one AI API key (`GEMINI_API_KEY`, `GROQ_API_KEY`, or `OPENAI_API_KEY`), plus optional `VIRUSTOTAL_API_KEY` and `ABUSEIPDB_API_KEY`:
   ```env
   AI_PROVIDER=auto
   GEMINI_API_KEY=your_gemini_key_here
   GROQ_API_KEY=your_groq_key_here
   OPENAI_API_KEY=your_openai_key_here
   VIRUSTOTAL_API_KEY=your_virustotal_key_here
   ABUSEIPDB_API_KEY=your_abuseipdb_key_here
   ```

4. **Run the application:**
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser and click **API Status** in the header to test all connected keys.

5. **Run automated tests:**
   ```bash
   python -m unittest discover -s tests -v
   ```

---

## Deployment (Vercel)
This repository includes `vercel.json` for serverless Python deployment:
1. Push the project to GitHub (`.gitignore` automatically excludes `.env`).
2. Import the repository in **Vercel**.
3. Add your environment variables (`GEMINI_API_KEY`, etc.) in **Vercel Project Settings -> Environment Variables**.
4. Deploy and test the live URL.

---

## Screenshots
> Add screenshots of the live CyberShield AI dashboard, URL Scanner, and AI Chatbot here before final submission.
