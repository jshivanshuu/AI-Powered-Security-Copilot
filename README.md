# AI-Powered-Security-Copilot
AI-Powered Security Copilot is a full-stack security analysis platform that scans source code and GitHub repositories to identify security vulnerabilities. It combines static code analysis with AI-powered insights to explain risks, suggest secure fixes, map findings to OWASP Top 10, and generate detailed security reports.

## Project structure

- `backend/` — FastAPI service: project/scan/vulnerability APIs, a built-in + Bandit + Semgrep static scanner, and Gemini-powered explanations. See `backend/requirements.txt` and `backend/.env.example`.
- `frontend/` — React (Vite) dashboard: create projects, upload code or a GitHub URL, run scans, and review findings with AI explanations. See `frontend/.env.example`.

## Getting started

**Backend** (requires PostgreSQL):

```bash
cd backend
cp .env.example .env   # set DATABASE_URL and GEMINI_API_KEY
pip install -r requirements.txt
uvicorn main:app --reload
```

**Frontend:**

```bash
cd frontend
cp .env.example .env   # set VITE_API_URL if the backend isn't on localhost:8000
npm install
npm run dev
```

Open the printed Vite URL (default `http://localhost:5173`) with the backend running on `http://localhost:8000`.
