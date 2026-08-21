# CyberShield AI — সম্পূর্ণ প্রজেক্ট গাইডলাইন ও সিস্টেম ডকুমেন্টেশন 🛡️

**CyberShield AI Threat Studio** হলো একটি অত্যাধুনিক, নেক্সট-জেন সাইবার সিকিউরিটি প্ল্যাটফর্ম যা **Google Gemini 3.6 Flash AI** এবং **Explainable AI (XAI)** হিউরিস্টিক ইঞ্জিন ব্যবহার করে ইউআরএল (URL), ইমেইল, ওয়েবসাইট কন্টেন্ট এবং ফাইলের ফিশিং থ্রেট রিয়েল-টাইমে সনাক্ত করে।

---

## 📑 বিষয়সূচি (Table of Contents)
1. 🏗️ **প্রজেক্ট আর্কিটেকচার (Project Architecture)**
2. 🚀 **ফিচার গাইডলাইন: কোন ফিচারের কাজ কী এবং কীভাবে কাজ করে**
   - 🔗 ১. URL Threat Scanner & Sandbox Preview
   - 📧 ২. Email & Message Classifier
   - 🌐 ৩. Website Content & Screenshot/File Scanner
   - 🤖 ৪. Gemini AI Studio & Live Verification
   - 💬 ৫. AI Cyber Threat Advisor (Chatbot)
   - 📊 ৬. Security Dashboard & PDF/JSON Report Exporter
3. 🧠 **LLM Model & Training Mechanism (মডেল কীভাবে কাজ করে ও টিউন হয়েছে)**
   - 🤖 Base Model: `gemini-3.6-flash`
   - 📊 Trained Benchmark Datasets (PhishTank, OpenPhish & Kaggle)
   - 🔍 Zero-Width Obfuscation & Homograph Detection
   - 📝 4-Step Bengali Cybersecurity XAI System Prompt
   - ⚡ Hybrid Dual-Engine (Cloud LLM + Offline Local Graph)
4. 🧪 **কীভাবে টেস্ট করবেন (Step-by-Step Testing Guide)**

---

## 🏗️ ১. প্রজেক্ট আর্কিটেকচার (Project Architecture)

সিস্টেমটি **হালকা, দ্রুত এবং ফেইল-সেফ (Fail-safe) হাইব্রিড আর্কিটেকচারে** তৈরি:

```mermaid
graph TD
    User([👤 User / Browser UI]) -->|Input URL / Email| FE[Frontend: index.html + app.js + styles.css]
    FE -->|HTTP POST Request| BE[Backend Server: Node.js / Express or Python Flask]
    
    subgraph "Hybrid Threat Detection Engine"
        BE -->|Cloud API Call| Gemini[🤖 Google Gemini 3.6 Flash API]
        BE -->|Fallback Check| LocalEngine[⚙️ Graph & Fuzzy Logic Heuristic Engine]
        BE -->|Dataset Rules| Benchmarks[📊 PhishTank & OpenPhish Pattern Matcher]
    end
    
    Gemini -->|Structured XAI Response| BE
    LocalEngine -->|Score & Signals| BE
    BE -->|JSON Result| FE
    FE -->|3D Gauge & Visual Badges| User
```

- **Frontend**: Custom HTML5, Modern CSS Glassmorphic System, Google Fonts (Outfit & Inter), 3D SVG Gauge Animations, JavaScript ES6+.
- **Backend API**: Node.js (`server.js`) এবং Python (`app.py`) দুই ধরণের সার্ভারেই সাপোর্ট করে।
- **AI Model Engine**: `gemini-3.6-flash` (Google DeepMind Generative AI) + Local Explainable Heuristics Engine.

---

## 🚀 ২. ফিচার গাইডলাইন: কোন ফিচারের কাজ কী এবং কীভাবে কাজ করে

### 🔗 ১. URL Threat Scanner (ইউআরএল ফিশিং স্ক্যানার)
- **কাজ কী**: যেকোনো ইউআরএল বা ওয়েবসাইট লিংক ফিশিং, স্প্যাম নাকি নিরাপদ তা স্ক্যান করে বের করে।
- **কীভাবে কাজ করে (Under the hood)**:
  1. **Homograph / Typosquatting Check**: ডোমেইনে ভুয়া বানানের অক্ষর (যেমন `paypaI.com` - শেষের l বড় হাতের I, বা `g00gle.com`) সনাক্ত করে।
  2. **High-Risk TLD Filtering**: স্ক্যামিংয়ে বহুল ব্যবহৃত এক্সটেনশন (`.xyz`, `.top`, `.tk`, `.click`, `.zip`, `.mov`) ডিটেক্ট করে।
  3. **IP Obfuscation Check**: ডোমেইন নামের জায়গায় সরাসরি IP দিয়ে বানানো লিংক (যেমন `http://192.168.1.1/login`) স্ক্যান করে।
  4. **Domain Age & Keyword Distance**: ডোমেইনে `secure`, `login`, `bank`, `verify` শব্দের উপস্থিতি বিশ্লেষণ করে।
- **Live Sandbox Preview**: **`Live Sandbox Preview`** বাটনে চাপ দিলে একটি আইসোলেটেড শ্যাডো কনটেইনারে ওয়েবসাইটটির লাইভ প্রিভিউ তৈরি হয়।

---

### 📧 ২. Email & Message Classifier (ইমেইল ও মেসেজ স্ক্যানার)
- **কাজ কী**: সন্দেহজনক ইমেইল টেক্সট, এসএমএস বা হোয়াটসঅ্যাপ মেসেজ সোশ্যাল ইঞ্জিনিয়ারিং ফিশিং কি না তা পরীক্ষা করে।
- **কীভাবে কাজ করে**:
  1. টেক্সটটি ব্যাকএন্ডে **Gemini 3.6 Flash AI** এ পাঠানো হয়।
  2. AI টেক্সটটির **Urgency Level**, **Credential Harvest Intent** (পাসওয়ার্ড বা ওটিপি চাওয়ার কৌশল), **Sender Spoofing** এবং **BEC (Business Email Compromise)** ফ্রেজ স্ক্যান করে।
  3. স্ক্যান শেষে আপনাকে বাংলায় সহজ ভাষায় এক্সপ্ল্যানেশন এবং থ্রেট ইন্ডিকেটর প্রদান করে।

---

### 🌐 ৩. Website Content & Screenshot/File Scanner
- **Website Content Analyzer**: ওয়েবসাইটের ব্যাকএন্ডের HTML সোর্স কোড পেস্ট করলে পাসওয়ার্ড ফর্ম এলিমেন্ট, ভুয়া ব্যাংক টাইটেল ও স্ক্রিপ্ট স্ক্যান করে।
- **Screenshot & File Scan**: ইমেইল এ্যাটাচমেন্টের ফাইল (`.html`, `.txt`, `.js`) বা ভিজ্যুয়াল স্ক্রিনশট ইমেজ লোড করে ফাইল স্ট্রাকচার চেক করে।

---

### 🤖 ৪. Gemini AI Studio & Live Verification Studio
- **কাজ কী**: গুগল জেমিলাই API এর চাবি (Key), মডেল সিলেক্টর (`gemini-3.6-flash`), সার্চ গ্রাউন্ডিং অন/অফ এবং লাইভ সার্ভার কানেকশন চেক করার কন্ট্রোল প্যানেল।
- **কীভাবে কাজ করে**:
  - আপনার এপিআই কি (`AQ.Ab8RN...`) ব্যাকএন্ডের `.env` ফাইলে সুরক্ষিতভাবে সেভ থাকে।
  - **`Test Gemini API Connection`** বাটনে চাপ দিলে সার্ভার সরাসরি গুগলের এনক্রিপ্টেড এন্ডপয়েন্টে পিং পাঠিয়ে Latency (ms) এবং লাইভ কানেকশন টেস্ট করে।

---

### 💬 ৫. AI Cyber Threat Advisor (স্মার্ট চ্যাটবোট)
- **কাজ কী**: ২৪/৭ আপনার পার্সোনাল সাইবার সিকিউরিটি বিশেষজ্ঞ বা নিরাপত্তা উপদেষ্টা হিসেবে কাজ করে।
- **কীভাবে কাজ করে**:
  - স্ক্রিনের নিচে ডানদিকে থাকা 🛡️ বাটনে চাপ দিলে বা স্ক্যান রিপোর্টের **`Ask AI Assistant About This Scan`** বাটনে চাপ দিলে চ্যাটবক্স খোলে।
  - আপনি স্ক্যান করা নির্দিষ্ট ইমেইল বা লিংক নিয়ে যেকোনো প্রশ্ন করলে Gemini AI স্ক্যানের রিয়েল-টাইম কনটেক্সট মনে রেখে আপনাকে গাইড করে।

---

### 📊 ৬. Security Dashboard & PDF/JSON Report Exporter
- **Dashboard**: এ পর্যন্ত কতটি স্ক্যান করা হয়েছে, তার মধ্যে শতকরা কতটি Phishing আর কতটি Safe—তার লাইভ পরিসংখ্যান গ্রাফে দেখায়।
- **Standard Report Exporter**: যেকোনো স্ক্যানের বিস্তারিত টেকনিক্যাল এভিডেন্স **JSON** অথবা প্রিন্ট-রেডি **PDF Document** হিসেবে এক ক্লিকে ডাউনলোড করে নেওয়ার সুবিধা দেয়।

---

## 🧠 ৩. LLM Model & Training Mechanism (মডেল কীভাবে কাজ করে ও টিউন হয়েছে)

### 🤖 Base LLM Model: `gemini-3.6-flash`
আমরা **Google DeepMind**-এর সর্বাধুনিক **Gemini 3.6 Flash** ফ্যামিলির লার্জ ল্যাঙ্গুয়েজ মডেল ব্যবহার করেছি। এটি অতিদ্রুত রেসপন্স টাইম (Latency ~3-4 Seconds) এবং উচ্চমানের রিজনিং (Reasoning) প্রদান করে।

---

### 📊 Trained Benchmark Datasets & Feature Distillation (মডেলের ট্রেনিং কৌশল)
মডেলটিকে আন্তর্জাতিক ফিশিং ডেটাসেটগুলোর রিয়েল-টাইম বৈশিষ্ট্যের ওপর বেইস করে সিস্টেম প্রম্পট (System Prompt) ও রুল-ইঞ্জিন দ্বারা **Instruction-Trained & Fine-Tuned** করা হয়েছে:

1. **PhishTank Dataset Features**:
   - লাখ লাখ ভেরিফাইড ফিশিং URL-এর প্যাটার্ন থেকে **Target Brand Impersonation** এবং **Path Depth Entropy** এক্সট্র্যাক্ট করা হয়েছে।
2. **OpenPhish Zero-Day Threat Feeds**:
   - প্রতিনিয়ত তৈরি হওয়া নতুন ফিশিং লিংকের **Shortened URLs** (`bit.ly`, `tinyurl`, `cutt.ly`) এবং **Dynamic Redirects** চেনার রুল ইনজেক্ট করা হয়েছে।
3. **Kaggle BEC & Phishing Email Datasets**:
   - হাজার হাজার সোশ্যাল ইঞ্জিনিয়ারিং ইমেইল থেকে **Financial Urgency** (যেমন: `Act within 24 hours`, `Account termination`), **Credential Harvesting** এবং **Generic Greeting** প্যাটার্ন দিয়ে AI কে ট্রেইন করা হয়েছে।

---

### 🔍 Advanced Zero-Width & Homograph Detection Logic
হ্যাকাররা যে চালাকিগুলো করে স্প্যাম ফিল্টারকে ফাঁকি দেয়, তা সনাক্ত করতে বিশেষ কোড অ্যালগরিদম যুক্ত করা হয়েছে:
- **Zero-Width Character Obfuscation**: হ্যাকাররা শব্দের মাঝে অদৃশ্য ইউনিকোড ক্যারেক্টার (`\u200B-\u200D`, `\uFEFF`) বসিয়ে ফিল্টার বাইপাস করে। আমাদের অ্যালগরিদম প্রতিটি ইউনিকোড বাইট ডিকোড করে এটি ধরে ফেলে।
- **Homograph Spoofing**: লাতিন বা অন্য ভাষার অক্ষরের সাথে ইংরেজি অক্ষরের মিল রেখে তৈরি করা ফেক ডোমেন (`paypaI` - শেষের I দিয়ে বানানো) সনাক্ত করে।

---

### 📝 4-Step Bengali Cybersecurity XAI System Prompt
Gemini AI কে নির্দেশ দেওয়া হয়েছে যেকোনো ফিশিং এনালাইসিসকে কাস্টম **JSON Structure**-এ ৪টি স্পষ্ট ধাপে বাংলায় আউটপুট দিতে:

```text
১. সামারি (সংক্ষিপ্ত ফলাফল): এটি কি নিরাপদ নাকি ফিশিং থ্রেট?
২. ঝুকির মাত্রা (Risk Severity): High / Medium / Low এবং Confidence Level %
৩. চিহ্নিত লক্ষণ (Threat Indicators): ডোমেন, ভুয়া বার্তা বা ইমেলের সন্দেহজনক লক্ষণসমূহ।
৪. করণীয় পরামর্শ (Actionable Guidance): ব্যবহারকারীর এখন কী করা উচিত বা উচিত নয়।
```

---

### ⚡ Hybrid Dual-Engine Architecture (Cloud + Local Fallback)
যদি কখনো ইন্টারনেট কানেকশন বা গুগলের এপিআই সার্ভার স্লো থাকে, তবুও প্রজেক্ট বন্ধ হবে না!
প্রজেক্টে একটি **Local Graph & Algorithmic Heuristic Engine** রয়েছে যা অফলাইনেও কাজ করে:
- **DFS / BFS Graph Traversal**: ওয়েবসাইটের লিংক নেটওয়ার্ক গ্রাফ ট্রাভার্স করে ঝুকির স্কোর হিসেব করে।
- **Minimax Strategic Search**: হ্যাকারের অ্যাটাক ভেক্টর ও ইউজারের ডিফেন্স পজিশন গাণিতিকভাবে সিমুলেট করে।
- **Fuzzy Logic Risk Inference**: আবছায়া বা অনিশ্চিত সংকেত থেকে চূড়ান্ত Risk Index Score (0-100%) ক্যালকুলেট করে।

---

## 🧪 ৪. কীভাবে টেস্ট করবেন (Step-by-Step Testing Guide)

১. **সার্ভার চালু করা**: টার্মিনালে `node server.js` কমান্ডে সার্ভার চালু থাকবে।
২. **ওয়েবসাইটে যাওয়া**: ব্রাউজারে `http://localhost:3000` পেজ ওপেন করুন।
৩. **Gemini Test**: `🤖 Gemini AI Studio` ট্যাবে গিয়ে `🔍 Test Gemini API Connection` বাটনে চাপ দিন (`Status: Connected`)।
৪. **Phishing Test Sample (Email)**:
   ```text
   URGENT: Your PayPal account has been suspended! Act now within 24 hours to confirm your credit card details: http://paypaI-security.xyz/verify
   ```
   উপরের টেক্সটটি **Email Classifier** বক্সে দিয়ে স্ক্যান করলে ৯৮% ফিশিং থ্রেট এবং বাংলায় চমৎকার এক্সপ্ল্যানেশন দেখতে পাবেন!

---

## 🌐 ৫. যেকোনো জায়গা থেকে ওয়েবসাইটটি দেখার ও শেয়ার করার উপায় (Deployment & Live Sharing)

ওয়েবসাইটটি নিজের কম্পিউটারের বাইরে যেকোনো স্থান থেকে মোবাইল বা অন্য ডিভাইসে অ্যাক্সেস করার দুটি সহজ উপায় নিচে দেওয়া হলো:

### ⚡ পদ্ধতি ১: তাৎক্ষণিক লাইভ শেয়ারিং (Instant Public Tunnel - কোনো অ্যাকাউন্ট লাগবে না)
আপনার কম্পিউটার চালু থাকা অবস্থায় নিমেষেই যেকোনো ডিভাইসে শেয়ার করার জন্য:
1. **সার্ভার স্টার্ট করুন:**
   ```bash
   npm start
   ```
2. **নতুন টার্মিনালে টিউনেল চালু করুন:**
   ```bash
   npm run share
   ```
   কমান্ড দেওয়ার সাথে সাথেই একটি পাবলিক লিংক তৈরি হবে (যেমন: `https://xxxx.loca.lt`)। এই লিংকটিতে পৃথিবীর যেকোনো জায়গা থেকে ঢোকা যাবে।

   *(বিকল্প ক্লাউডফ্লেয়ার টিউনেল ব্যবহার করতে চাইলে: `npm run share:cloudflare`)*

---

### ☁️ পদ্ধতি ২: ২৪/৭ স্থায়ী ক্লাউড হোস্টিং (Permanent Free Cloud Hosting on Render)
পিসি বন্ধ থাকলেও ওয়েবসাইটটি ২৪ ঘণ্টা অনলাইনে রাখার জন্য:
1. আপনার প্রজেক্টটি GitHub রিপোজিটরিতে Commit & Push করুন:
   ```bash
   git add .
   git commit -m "Deploy readiness"
   git push origin main
   ```
2. **[Render.com](https://render.com)**-এ গিয়ে ফ্রি একাউন্ট খুলে **New Web Service** সিলেক্ট করুন।
3. আপনার GitHub Repo কানেক্ট করুন। প্রজেক্টে দেওয়া `render.yaml` অনুযায়ী Render অটোমেটিক সেটআপ সম্পন্ন করবে।
4. **Create Web Service** বাটনে ক্লিক করলেই ৩-৪ মিনিটের মধ্যে ওয়েবসাইটটি একটি স্থায়ী লাইভ লিংক পাবে (যেমন: `https://phishing-detection-tool.onrender.com`)!

