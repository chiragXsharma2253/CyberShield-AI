# Prompt Engineering Documentation — CyberShield AI

This document satisfies **Section 2.2 (Five Parts of a Good Prompt)** and **Section 2.4 (Effective Use of Prompt Engineering)** of the *Prompt Engineering – Third Semester Final Project Guidelines*.

---

## 1. Project Initiation Using the Five Parts of a Good Prompt (Section 2.2)

Before writing application code, we designed our master project-building prompt using all five required components:

### Initial 5-Part Project Prompt

1. **Role:**
   > Act as a Senior Full-Stack Cybersecurity Engineer and UI/UX Architect experienced in Python Flask, REST APIs, and modern accessible web design.

2. **Task:**
   > Build **CyberShield AI**, a fully functional AI-powered cybersecurity web application with five interactive modules: an AI Security Chatbot, URL & Phishing Scanner, Email/SMS Threat Analyzer, Password Strength Auditor, and IP & Security Log Inspector.

3. **Context:**
   > This is a Third-Semester Engineering Final Project for students, developers, and everyday internet users. Phishing links, social-engineering messages, and weak passwords are the top entry points for cyberattacks. CyberShield AI solves this by combining deterministic security heuristics with live threat-intelligence APIs and generative AI explanations.

4. **Constraints:**
   > - Backend must use Python Flask (`app.py`) with modular services (`services/ai_service.py`, `services/threat_intel.py`, `services/env_loader.py`).
   > - Frontend must use semantic HTML5, modern responsive CSS, and vanilla JavaScript (`fetch` API).
   > - **Zero hardcoded API keys**: load `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENAI_API_KEY`, `VIRUSTOTAL_API_KEY`, and `ABUSEIPDB_API_KEY` from `.env` (gitignored) and support safe `.env.example` templates.
   > - Include strict input validation, HTTP timeout handling, and graceful user-facing error messages for missing keys, rate limits (429), or invalid inputs.
   > - Include a deployment config (`vercel.json`) and automated unit tests (`tests/test_app.py`).

5. **Output Format:**
   > Deliver the complete directory structure, modular source code files, `.env.example`, `.gitignore`, `requirements.txt`, `vercel.json`, `README.md`, and unit tests.

### How Each Component Contributed
- **Role** set the security-first coding style (input validation, no secret leakage, defensive-only chatbot guardrails).
- **Task** defined the exact 5-module scope so no feature was missed.
- **Context** shaped the user-friendly explanations and educational tone of the AI responses.
- **Constraints** prevented insecure practices (such as calling AI APIs directly from client-side JS with exposed keys).
- **Output Format** produced a clean, modular, GitHub- and Vercel-ready repository.

---

## 2. Iterative Prompt Refinement & Techniques (Section 2.4)

### Technique 1: Role-Based & Constraint-Based Prompting (Chatbot System Prompt)
- **Initial Prompt:**
  > *"You are a helpful cybersecurity assistant. Answer user questions."*
- **Weakness:** Too vague; could give overly long essays or unsafe offensive hacking steps.
- **Refined Prompt (used in `services/ai_service.py`):**
  > *"You are CyberShield AI, an expert cybersecurity analyst and educator. Help users identify phishing, malicious URLs, social engineering, insecure passwords, network threats, and software vulnerabilities. Provide clear, accurate, actionable, defensive cybersecurity guidance. Never provide instructions for attacking systems, writing malware, or bypassing security controls. Keep explanations structured with concise bullet points and practical next steps."*
- **Observed Improvement:** Responses became consistently structured, strictly defensive, and actionable for non-experts.

### Technique 2: Context-Based + Structured Prompting (URL & Email Analysis)
- **Initial Prompt:**
  > *"Is this URL safe? http://paypal-verify-login.xyz/account"*
- **Weakness:** The LLM had to guess structural details without deterministic evidence.
- **Refined Prompt (used in `app.py` `/api/scan-url`):**
  > *"Analyze this URL security scan: URL: `{normalized_url}`, Heuristic Risk Score: `{risk_score}/100 ({risk_level})`, Heuristic Findings: `{findings}`, VirusTotal: `{vt_result}`. Provide a concise 3-bullet verdict and safety recommendation for an everyday user."*
- **Observed Improvement:** Grounding the AI with real heuristic findings and VirusTotal counts eliminated hallucinations and produced accurate, consistent 3-bullet verdicts.

### Technique 3: Step-by-Step / Chain Prompting (API Error Handling & Diagnostics)
- **Prompt:**
  > *"Step 1: List all failure modes when connecting Gemini, Groq, OpenAI, VirusTotal, and AbuseIPDB APIs (missing key, 401/403, 429 rate limit, timeout, malformed JSON). Step 2: Design a unified `AIServiceError` exception and `/api/test-keys` diagnostic endpoint that tests each key without exposing secret values."*
- **Observed Improvement:** Caught edge cases like empty `candidates` arrays in Gemini responses and missing keys before deployment.

### Technique 4: Reverse Prompting & Response Evaluation
- **Prompt:**
  > *"Review the CyberShield AI `/api/chat` and `/api/scan-url` endpoints as a security auditor. What prompt or validation gaps could cause crashes or prompt injection?"*
- **Observed Improvement:** Led to adding `MAX_INPUT_CHARS = 4000`, conversation history truncation (`history[-10:]`), and escaping all AI output in the frontend (`escapeHtml()`).
