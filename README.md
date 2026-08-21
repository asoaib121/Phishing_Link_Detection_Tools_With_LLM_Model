# 🛡️ CyberShield-LLM-Phishing-Detector

[![Google Gemini 3.6 Flash](https://img.shields.io/badge/AI_Model-Gemini_3.6_Flash-blue?style=for-the-badge&logo=google)](https://ai.google.dev/)
[![Node.js](https://img.shields.io/badge/Node.js-v18+-green?style=for-the-badge&logo=node.js)](https://nodejs.org/)
[![Python Flask](https://img.shields.io/badge/Python-Flask_Backend-black?style=for-the-badge&logo=flask)](https://flask.palletsprojects.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)

**CyberShield LLM Phishing Detector** is an advanced, enterprise-grade cybersecurity threat analysis studio powered by **Large Language Models (Google Gemini 3.6 Flash)** and **Explainable AI (XAI) Heuristics**. It detects phishing URLs, malicious emails, zero-width obfuscation, and brand impersonation in real time with human-readable Bengali security explanations.

---

## 🌟 Key Features

- 🤖 **LLM-Powered Phishing Detection:** Deep contextual email and website content analysis using **Google Gemini 3.6 Flash**.
- 🔗 **URL Threat Scanner & Sandbox Preview:** Scans URLs against heuristic risk indicators and known blacklist patterns.
- 📧 **LLM Email Classifier:** Analyzes phishing emails, credential lures, and urgent action tricks.
- 🧠 **Explainable AI (XAI):** Provides transparent risk severity, confidence scores, threat indicators, and actionable guidance in Bengali.
- ⚡ **Hybrid Dual-Engine:** Features an offline algorithmic fallback (DFS/BFS Graph Traversal, Minimax attack simulation, Fuzzy risk inference) if cloud API connectivity is limited.
- 🌐 **Live Sharing & Cloud Deployment Ready:** Includes instant local tunneling (`npm run share`) and 24/7 one-click cloud hosting support (`render.yaml`, `Procfile`, `vercel.json`).

---

## 🚀 Quick Start

### 1. Install Dependencies
```bash
npm install
# or for Python
pip install -r requirements.txt
```

### 2. Configure Environment Variables
Create a `.env` file in the root directory:
```env
GEMINI_API_KEY=your_gemini_api_key_here
PORT=3000
```

### 3. Run Locally
**Node.js Server:**
```bash
npm start
```
**Python Flask Backend:**
```bash
npm run start:python
```
Open `http://localhost:3000` in your browser.

---

## 🌐 Instant Public Tunnel & Sharing
To share your running local server live with anyone:
```bash
npm run share
```

---

## 📄 License
This project is open-source and available under the [MIT License](LICENSE).
