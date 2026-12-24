# UNDERSTANDING.md — ScamShield Engineering Blueprint

> **Purpose of this document:** Single source of truth for designing, building, testing, and demonstrating **ScamShield** for the Mini Project Exhibition (Category 1: AI-Based Chatbot Development). Every technical decision here is constrained to **$0 cost**, **offline exhibition resilience**, and **measurable accuracy**.

---

## 1. Problem Understanding & Core Thesis

### What problem are we solving?
Everyday users in India face sophisticated social-engineering attacks across SMS, WhatsApp, Telegram, email, and QR codes:
- **UPI Collect / QR Traps:** Scammers send a `upi://pay` or `upi://mandate` QR code claiming *"Scan to receive ₹4,000 cashback/refund."*
- **"Digital Arrest" Coercion:** Impersonators pose as Police, CBI, Customs, or TRAI officials threatening immediate arrest unless money is transferred for "verification."
- **Urgent Utility / Bank KYC Phishing:** Messages from 10-digit personal numbers claiming electricity disconnection tonight or bank account suspension with lookalike links or malicious `.apk` files.
- **Job / Scholarship / Task Scams:** Fake registration fees or Telegram micro-task traps targeting students.

### Why standard AI chatbots fail at this
1. **Hallucinated reassurance:** A raw LLM only reads surface text. It can call a cleverly worded phishing message "safe" or invent non-existent helpline steps.
2. **Blindness to protocol mechanics:** A text-only prompt wrapper does not decode QR images, inspect `upi://` URI parameters, check domain homoglyphs, or validate Indian TRAI SMS sender headers.
3. **Zero active inoculation:** Telling users "be careful" does not build muscle memory under panic. Users need safe rehearsal against scammer pressure tactics.
4. **Privacy leakage:** Pasting raw bank SMS messages containing OTPs, phone numbers, or account details directly into third-party APIs is unsafe.

### Our Thesis
**ScamShield** is a **neuro-symbolic scam-defence system**, not a prompt wrapper.
1. **Deterministic + Statistical Triage first:** Rules, URI/QR inspection, and a trained multilingual classifier produce an auditable risk score and evidence list.
2. **Grounded RAG second:** Official RBI, CERT-In, Sanchar Saathi, and `cybercrime.gov.in` advisories provide cited guidance.
3. **LLM last:** The LLM translates structured evidence into plain language (English, Hindi, Hinglish, Marathi/Konkani) and powers an interactive **Scam Dojo** simulator.

---

## 2. Competition Rubric Alignment (100 Marks)

| Criteria | Marks | How ScamShield Earns Full Marks |
| :--- | :---: | :--- |
| **1. Innovation & Originality** | 15 | Combines QR/`upi://` intent verification, hybrid ML+rule risk scoring, abstention (`UNCERTAIN` state), and an interactive adversarial **Scam Dojo**. |
| **2. Relevance & Practical Application** | 15 | Built around real Indian threats (UPI QR scams, Digital Arrest, TRAI header spoofing) + differentiates **Chakshu** (unclicked report) vs **1930** (financial loss). |
| **3. AI Implementation & Accuracy** | 20 | Calibrated classifier (TF-IDF baseline -> quantized ONNX multilingual transformer), RAG with source citations, zero-leakage test metrics (Precision, Recall, F1, FPR). |
| **4. Functionality & User Interaction** | 20 | 3 clear modes (**Inspect**, **Scam Dojo**, **Emergency First-Aid**), highlighted red-flag spans, screenshot/QR upload, PII privacy mask preview. |
| **5. Technical Implementation** | 15 | Modular FastAPI backend, PII scrubber before inference, ONNX CPU optimization, 3-tier LLM fallback (Free Cloud -> Local Ollama -> Offline Template). |
| **6. Presentation, Demo & Q&A** | 15 | Live judge challenge in Scam Dojo, ablation table proving hybrid beats single-model, honest discussion of false positives and failure modes. |

---

## 3. System Architecture

### High-Level Data Flow

```text
+-------------------------------------------------------------------------+
|                        USER INTERFACE (Streamlit)                       |
|   [Tab 1: Inspect Message/QR]  [Tab 2: Scam Dojo]  [Tab 3: First-Aid]   |
+------------------------------------+------------------------------------+
                                     | REST JSON (FastAPI)
                                     v
+-------------------------------------------------------------------------+
|                    PREPROCESSING & PRIVACY GATEWAY                      |
|  1. Image Decoder: OpenCV QR Extractor + Tesseract OCR (eng+hin+mar)    |
|  2. PII Scrubber: Masks OTPs, Phone Nos, Aadhaar, PAN, Card Nos         |
|  3. Language & Script Detector (English / Devanagari / Romi-Hinglish)   |
+-----------------+------------------+------------------+-----------------+
                  |                  |                  |
                  v                  v                  v
     +--------------------+ +------------------+ +--------------------+
     | SIGNAL 1:          | | SIGNAL 2:        | | SIGNAL 3:          |
     | Deterministic      | | Supervised ML    | | Grounded RAG       |
     | Inspector          | | Classifier       | | Retriever          |
     |                    | |                  | |                    |
     | - URL / TLD /      | | - Baseline:      | | - Multilingual     |
     |   Lookalike check  | |   Calibrated     | |   MiniLM Embedder  |
     | - UPI URI parser   | |   TF-IDF + Linear| | - Local FAISS Index|
     |   (pay/mandate vs  | | - V2: Fine-tuned | | - Corpus: RBI,     |
     |   "receive" claim) | |   MuRIL/mDistil  | |   CERT-In, 1930,   |
     | - TRAI SMS Header  | |   (ONNX int8 CPU)| |   Sanchar Saathi   |
     | - `.apk`/RemoteApp | | - Token salience | |                    |
     +---------+----------+ +--------+---------+ +---------+----------+
               |                     |                     |
               +---------------------+---------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                   FUSION & ABSTENTION ENGINE (Python)                   |
|  - Computes weighted risk + applies hard safety overrides               |
|  - Checks signal disagreement -> triggers `UNCERTAIN` if ambiguous      |
|  - Emits structured `EvidenceBundle` JSON (LLM cannot alter verdict!)   |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|                    LLM EXPLANATION & DOJO ADAPTER                       |
|   Primary: Free Cloud API (Groq/Gemini)  -->  Fallback 1: Local Ollama  |
|   Fallback 2: Deterministic Offline Template Renderer (Zero-Wi-Fi safe) |
+-------------------------------------------------------------------------+
```

### Key Architectural Principle: Separation of Verdict and Narration
- **The Fusion Engine owns the verdict.** The LLM receives a locked JSON `verdict` and `evidence_items` list and is strictly instructed to explain *why* those signals fired in the user's language.
- Even if the LLM fails or Wi-Fi drops, the system still outputs the exact same risk score, highlighted spans, decoded QR payload, and cited action steps.

---

## 4. Deep Dive: The Tri-Signal Risk Engine

### Signal 1: Deterministic Protocol & Heuristic Inspector (`inspector/rules.py`)
Zero-hallucination checks tailored to Indian scam mechanics:
1. **UPI Deep-Link Contradiction Check (High-Precision Override):**
   - Parses `upi://pay?...` and `upi://mandate?...` from links or decoded QR codes (`pa`, `pn`, `am`, `mode`).
   - If the URI is `upi://pay` or `upi://mandate` **AND** the message text contains receive/refund/cashback claims (*"receive", "credit to your account", "cashback", "refund", "won"*), trigger **CRITICAL OVERRIDE (`HIGH_RISK`)**: *A `upi://pay` request always deducts money; you never scan a payment QR or enter a UPI PIN to receive funds.*
2. **TRAI DLT Sender Header Verification:**
   - Valid Indian institutional SMS headers follow `<2-char Telco/Circle>-<EntityID>-<P|S|T|G>` (e.g., `VM-SBIINB-T`, `AD-HDFCBK-S`, `JD-CYBERC-G`).
   - If a message claims to be a bank, government agency, or electricity board **AND** comes from a 10-digit personal mobile number (`+91...`) or personal messaging handle, add a major sender-mismatch flag.
3. **URL & Domain Forensics (`urllib.parse` + `tldextract` + `rapidfuzz`):**
   - Flags URL shorteners (`bit.ly`, `tinyurl`, `cutt.ly`) hiding destination domains in financial/KYC messages.
   - Flags high-abuse TLDs (`.top`, `.xyz`, `.buzz`, `.click`, `.loan`) paired with banking/government keywords.
   - Computes string similarity (`rapidfuzz`) against protected Indian brands (`sbi.co.in`, `hdfcbank.com`, `icicibank.com`, `indiapost.gov.in`, `parivahan.gov.in`) to catch typosquatting (`sbi-kyc-update.com`, `hdfcbnk.in`).
4. **Dangerous Payload & Coercion Triggers:**
   - Direct `.apk` download prompts (e.g., *PM-Kisan.apk*, *RTO-Challan.apk*, *CustomerSupport.apk*).
   - Remote screen-sharing requests (*AnyDesk*, *RustDesk*, *TeamViewer*, *QuickSupport*) combined with banking/KYC claims.
   - "Digital Arrest" coercion lexicon (*CBI warrant*, *narcotics parcel*, *Skype/WhatsApp video interrogation*, *stay on video call*, *RBI verification account*).

### Signal 2: Supervised ML Classifier (`models/classifier.py`)
- **Stage A (Baseline — build first):** `TfidfVectorizer` combining word n-grams `(1,2)` and character n-grams `(3,5)` (catches obfuscated text like `k.y.c`, `b@nk`, `u.p.i`) + `LogisticRegression` wrapped in `CalibratedClassifierCV`. Gives fast probabilities and exact top-weighted phrase spans for UI highlighting.
- **Stage B (Upgrade):** Fine-tuned `google/muril-base-cased` (or `distilbert-base-multilingual-cased`) trained on free Google Colab GPU, exported via `optimum` to **quantized `int8` ONNX** for <50ms local CPU inference.

### Signal 3: Grounded RAG Retriever (`rag/retriever.py`)
- **Corpus (`data/knowledge_base/`):** 25–40 clean, chunked Markdown cards with explicit metadata (`source_org`, `title`, `url`, `last_verified_date`) sourced from:
  - RBI *"Be(A)ware"* booklet on financial fraud modus operandi
  - National Cyber Crime Reporting Portal (`cybercrime.gov.in`) & **1930** workflow
  - DoT **Sanchar Saathi (`sancharsaathi.gov.in`) — Chakshu** portal guidelines
  - CERT-In advisories on Digital Arrest and malicious `.apk` files
- **Stack:** `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2` + local `faiss-cpu` index.

### Fusion & Abstention Logic (`engine/fusion.py`)
Let:
- $P_{\text{ml}} \in [0, 1]$ = calibrated scam probability from Signal 2
- $S_{\text{rule}} \in [0, 1]$ = normalized risk score from Signal 1
- `hard_override` = boolean (e.g., `upi://pay` receive contradiction, `.apk` bank lure, verified typosquatted bank URL)

Decision rules:
1. If `hard_override == True` -> **`HIGH_RISK`** (Score $\ge 0.90$).
2. Else compute $S_{\text{final}} = 0.55 \cdot P_{\text{ml}} + 0.45 \cdot S_{\text{rule}}$.
3. **Disagreement / Abstention Gate:** If $|P_{\text{ml}} - S_{\text{rule}}| > 0.55$ (e.g., ML says 0.80 scam because of urgent words like *"account debited immediately"*, while Sender Header is a genuine `-T` bank alert with zero links) -> output **`UNCERTAIN — Verify via Official App`** instead of triggering a false alarm.
4. Thresholds:
   - $S_{\text{final}} \ge 0.70 \rightarrow$ **`HIGH_RISK`**
   - $0.45 \le S_{\text{final}} < 0.70 \rightarrow$ **`SUSPICIOUS`**
   - Disagreement gate triggered or $0.35 \le S_{\text{final}} < 0.45 \rightarrow$ **`UNCERTAIN`**
   - $S_{\text{final}} < 0.35 \rightarrow$ **`LIKELY_SAFE`**

---

## 5. Three Product Modes (User Experience)

### Mode 1: Inspect (Message, Screenshot & QR Triage)
- **Inputs:** Pasted message text, optional Sender ID field, or uploaded screenshot/QR image.
- **Privacy Shield Preview:** Shows the user `Redacted Text` (`<OTP_MASKED>`, `<PHONE_MASKED>`) before analysis runs.
- **Outputs:**
  1. Color-coded Verdict Banner (`HIGH RISK`, `SUSPICIOUS`, `UNCERTAIN`, `LIKELY SAFE`) + confidence bar.
  2. Annotated message box highlighting suspicious phrases and decoded URLs/UPI parameters.
  3. Evidence Breakdown Cards (Protocol/URL Check, ML Score, Matched Official Advisory with citation).
  4. Action button: *"Not clicked yet? Report on Chakshu"* vs *"Already clicked/paid? Open Emergency First-Aid."*

### Mode 2: Scam Dojo (Interactive Role-Play Trainer)
- User picks a scenario:
  1. *Fake Police/Customs "Digital Arrest" Notice*
  2. *OLX / Marketplace Buyer QR Code Trap*
  3. *Tonight Electricity Disconnection + `.apk` Support App*
  4. *College Scholarship Processing Fee Scam*
- Every bot turn carries a visible `[SIMULATION — DO NOT ENTER REAL DATA]` watermark.
- **Deterministic Referee (`dojo/referee.py`):** Runs alongside the LLM persona for max 5 turns:
  - **Fail Condition:** User agrees to pay, shares a mock OTP/PIN, agrees to install screen-sharing software, or stays isolated on a fake interrogation call.
  - **Win Condition:** User identifies the manipulation tactic, insists on independent verification via an official number/website, or spots the `upi://pay` trap.
- Ends with a **Tactical Scorecard** showing exact psychological triggers used (Urgency, Authority, Fear, Greed) and how the user handled them.

### Mode 3: Emergency First-Aid (Golden Hour Incident Response)
- Guided 3-question triage for someone already targeted:
  1. *Did money leave your bank/UPI account?*
  2. *Did you install an unknown `.apk` or screen-sharing app (AnyDesk/RustDesk)?*
  3. *Did you enter your UPI PIN, OTP, netbanking password, or card CVV?*
- Outputs a prioritized **Golden Hour Checklist** (cited from `cybercrime.gov.in` / RBI / CERT-In):
  - Financial loss -> Immediate **1930** call to freeze recipient trail + bank dispute steps.
  - Malicious `.apk` / remote app -> Turn **Airplane Mode ON** immediately before uninstalling, preserve evidence, reset credentials from a clean device.
- **Auto-Drafts a Complaint Summary** (timestamp, scam category, suspect phone/UPI/URL extracted from Mode 1, UTR placeholder) ready to copy-paste into `cybercrime.gov.in` or **Sanchar Saathi (Chakshu)**.

---

## 6. Zero-Rupee ($0) Tech Stack

| Layer | Tool / Library | Cost | Why This Choice |
| :--- | :--- | :---: | :--- |
| **Frontend UI** | `Streamlit` | $0 | Rapid interactive tabs, file uploads, custom HTML span highlighting in pure Python. |
| **Backend API** | `FastAPI` + `Pydantic v2` | $0 | Strict JSON contracts, clean separation of UI and AI logic, auto Swagger docs (`/docs`). |
| **OCR & QR** | `pytesseract` + `opencv-python-headless` | $0 | `cv2.QRCodeDetector()` avoids external C DLL bugs; Tesseract supports `eng+hin+mar` (Devanagari). |
| **URL Forensics** | `urllib.parse`, `tldextract`, `rapidfuzz` | $0 | Fast deterministic domain parsing and brand typosquatting detection. |
| **ML Classifier** | `scikit-learn` -> `transformers` + `onnxruntime` | $0 | Train on free Google Colab T4; run quantized ONNX locally on laptop CPU in <50ms. |
| **Vector RAG** | `sentence-transformers` + `faiss-cpu` | $0 | Runs in-memory from local files; zero external database setup. |
| **LLM Layer** | Free Cloud API (Groq/Gemini) + `Ollama` (`qwen2.5:3b` / `llama3.2:3b`) | $0 | Fast cloud responses when online; seamless local offline fallback if venue Wi-Fi fails. |
| **Testing** | `pytest` | $0 | Automated verification of PII scrubbing, UPI rules, and API schemas. |

---

## 7. Repository Directory Structure

```text
scamshield/
├── UNDERSTANDING.md              # This engineering blueprint
├── README.md                     # Public setup guide, screenshots & benchmark summary
├── requirements.txt              # Pinned Python dependencies
├── .env.example                  # API keys (optional) & runtime mode flags
│
├── app/
│   ├── ui_streamlit.py           # 3-tab Streamlit interface (Inspect, Dojo, First-Aid)
│   └── api_fastapi.py            # FastAPI endpoints (/inspect, /dojo/step, /firstaid)
│
├── core/
│   ├── schemas.py                # Pydantic data contracts (Input, Evidence, Verdict)
│   ├── pii_scrubber.py           # Regex + Luhn PII masking before inference
│   ├── media_parser.py           # OpenCV QR decoder + Tesseract OCR pipeline
│   ├── rules_inspector.py        # Signal 1: UPI URI, TRAI headers, URL/TLD, .apk rules
│   ├── ml_classifier.py          # Signal 2: TF-IDF baseline & ONNX transformer wrapper
│   ├── rag_retriever.py          # Signal 3: FAISS search over official advisories
│   ├── fusion_engine.py          # Weighted scoring, hard overrides & abstention gate
│   ├── llm_adapter.py            # Cloud API -> Local Ollama -> Template fallback
│   ├── dojo_engine.py            # Role-play scenarios & deterministic win/fail referee
│   └── firstaid_planner.py       # Triage tree & cybercrime.gov.in report generator
│
├── data/
│   ├── knowledge_base/           # Curated Markdown cards (RBI, CERT-In, 1930, Chakshu)
│   ├── raw/                      # Public SMS spam datasets (gitignored if large)
│   ├── processed/                # Cleaned train/val/test splits + hard-negative set
│   └── demo_samples/             # Safe test screenshots, QR images & tricky SMS cases
│
├── scripts/
│   ├── build_faiss_index.py      # Embeds knowledge_base/ into local FAISS index
│   ├── train_baseline.py         # Trains calibrated TF-IDF + LogisticRegression
│   ├── colab_finetune_onnx.ipynb # Colab notebook for MuRIL/mDistilBERT -> int8 ONNX
│   └── evaluate_benchmark.py     # Generates Precision, Recall, F1, FPR & ablation table
│
└── tests/
    ├── test_pii_scrubber.py
    ├── test_upi_and_url_rules.py
    ├── test_fusion_abstention.py
    └── test_api_contracts.py
```

---

## 8. Internal Data Contracts (`core/schemas.py`)

Defining strict schemas upfront prevents spaghetti code between backend and UI:

```json
{
  "request_id": "uuid-v4",
  "redacted_text": "Dear customer your SBI a/c will be blocked tonight. Update PAN at http://sbi-kyc-verify.top or call <PHONE_MASKED>",
  "decoded_qr_uri": null,
  "verdict": "HIGH_RISK",
  "risk_score": 0.94,
  "abstained": false,
  "signals": {
    "ml_probability": 0.91,
    "rule_score": 0.98,
    "hard_override_triggered": true,
    "disagreement_delta": 0.07
  },
  "highlighted_spans": [
    {"text": "blocked tonight", "reason": "Artificial urgency"},
    {"text": "http://sbi-kyc-verify.top", "reason": "Brand impersonation ('sbi') on high-risk '.top' TLD"}
  ],
  "evidence_cards": [
    {
      "source": "RULE_ENGINE",
      "code": "BRAND_TYPOSQUAT_URL",
      "severity": "CRITICAL",
      "detail": "Domain 'sbi-kyc-verify.top' mimics official domain 'sbi.co.in' and uses unencrypted HTTP."
    },
    {
      "source": "RAG_ADVISORY",
      "title": "RBI Be(A)ware: KYC Updation Fraud",
      "citation_url": "https://rbi.org.in/",
      "snippet": "Banks never ask customers to click SMS links or install third-party apps to update KYC."
    }
  ],
  "explanation": {
    "language": "en",
    "summary": "This message is almost certainly a KYC phishing scam...",
    "recommended_actions": [
      "Do not click the link or call the number in the message.",
      "Verify your account status only by opening your official bank app directly.",
      "Report this unclicked message on Sanchar Saathi (Chakshu)."
    ],
    "llm_mode_used": "ollama_local"
  }
}
```

---

## 9. Step-by-Step Build Plan (6 Phases)

> **Rule while building:** Do not start Phase $N+1$ until the "Done When" check of Phase $N$ passes. Phases 1–4 already produce a complete, competition-ready system; Phases 5–6 elevate it to a top-winning project.

### Phase 1: Foundation, PII Scrubber & Deterministic Inspector
- [ ] Set up virtual environment, `requirements.txt`, repo structure, and `core/schemas.py`.
- [ ] Build `pii_scrubber.py` to mask Indian mobile numbers, OTP patterns, Aadhaar/PAN formats, and card numbers.
- [ ] Build `rules_inspector.py`:
  - [ ] `upi://pay` and `upi://mandate` parser + receive/cashback contradiction detector.
  - [ ] TRAI SMS header validator (`-P/-S/-T/-G` vs 10-digit mobile numbers).
  - [ ] URL parser (`tldextract` + `rapidfuzz` brand lookalike check + `.apk` / remote-access app detector).
- [ ] Write `pytest` unit tests covering 15 tricky scam and legitimate inputs.
- **Done When:** Running `pytest` passes 100%, and a CLI script accurately catches a fake `upi://pay` cashback URI and a lookalike bank URL.

### Phase 2: Dataset Curation, Baseline ML & Fusion Engine
- [ ] Combine public SMS spam data (e.g., UCI SMS Spam Collection) with **150–300 manually curated & anonymized Indian examples**:
  - *Scam classes:* UPI QR/collect, Digital Arrest, KYC/electricity disconnection, fake job/Telegram task, parcel customs, malicious `.apk`.
  - *Hard-negative safe classes (crucial!):* Genuine bank debit alerts with `-T` headers, genuine OTP alerts ("Do not share this OTP..."), genuine college deadline reminders, delivery notifications.
- [ ] Split strictly into **Train (70%) / Validation (15%) / Held-Out Test (15%)** — ensure near-duplicate templates do not leak across splits.
- [ ] Train calibrated TF-IDF + LogisticRegression (`scripts/train_baseline.py`) and extract top token spans.
- [ ] Implement `fusion_engine.py` with the Disagreement / Abstention Gate (`UNCERTAIN`).
- **Done When:** FastAPI `/inspect` returns a complete `EvidenceBundle` JSON in <100ms with calibrated probabilities and zero LLM dependency.

### Phase 3: Grounded RAG, First-Aid Mode & Streamlit UI
- [ ] Create 25–40 Markdown advisory cards in `data/knowledge_base/` from RBI, CERT-In, `cybercrime.gov.in`, and Sanchar Saathi (Chakshu).
- [ ] Build `build_faiss_index.py` and `rag_retriever.py`.
- [ ] Implement `llm_adapter.py` with 3-tier fallback (Free Cloud API -> Local Ollama -> Offline Template).
- [ ] Build `firstaid_planner.py` (3-question Golden Hour triage + copyable `cybercrime.gov.in` incident draft).
- [ ] Build `ui_streamlit.py` connecting Inspect Mode and First-Aid Mode.
- **Done When:** You can unplug Wi-Fi, paste a scam SMS in Streamlit, see highlighted red flags, read cited RBI advice, and generate a First-Aid incident report offline.

### Phase 4: Screenshot OCR, QR Code Trap Detector & Scam Dojo
- [ ] Add `media_parser.py` using `cv2.QRCodeDetector()` and `pytesseract`.
- [ ] Generate 3 safe test QR codes (`upi://pay?pa=merchant@upi&pn=RefundDept&am=4500&cu=INR`) paired with fake "Scan to claim ₹4,500 scholarship/OLX payment" images for `data/demo_samples/`.
- [ ] Build `dojo_engine.py` with 4 scripted Indian scam personas, turn limit (5 turns), `[SIMULATION]` watermark, and deterministic pass/fail referee.
- **Done When:** Uploading a fake cashback QR screenshot immediately flags the `upi://pay` direction mismatch, and a user can play a complete 3-minute Scam Dojo round with a tactical debrief.

### Phase 5: Multilingual Support & Transformer ONNX Upgrade
- [ ] Add Hindi, Hinglish, and Marathi/Konkani (Devanagari + common Romi phrases) examples to train/test sets.
- [ ] Run `colab_finetune_onnx.ipynb` on free Google Colab T4 (`google/muril-base-cased` or `distilbert-base-multilingual-cased`), export quantized `int8` ONNX model, and plug into `ml_classifier.py`.
- [ ] Add language selector in UI (`English`, `हिंदी`, `कोंकणी / मराठी`) so explanations render clearly for local users.
- **Done When:** Quantized ONNX model outperforms or matches TF-IDF on Hinglish/Devanagari test cases while staying <100ms on laptop CPU.

### Phase 6: Benchmarking, Ablation Study & Exhibition Rehearsal
- [ ] Run `evaluate_benchmark.py` on the untouched Held-Out Test Set and record:
  - Precision, Recall, F1-Score
  - **Hard-Negative False Positive Rate** (how often genuine bank OTP/debit SMS get wrongly flagged)
  - **Ablation Comparison:** Rules-Only vs ML-Only vs Hybrid ScamShield
- [ ] Record a 90-second backup demo video (insurance against laptop/projector issues).
- [ ] Practice a crisp 4-minute live demo + judge Q&A answers.
- **Done When:** `README.md` has real benchmark tables, offline fallback is verified in Airplane Mode, and any team member can explain every module without reading slides.

---

## 10. Evaluation & Integrity Protocol

To stand out in the **AI Implementation & Response Accuracy (20 Marks)** category, follow strict ML hygiene:
1. **Never evaluate on training templates:** Group variations of the same scam template in the same split so accuracy isn't artificially inflated (if you see 99.9% accuracy, check for data leakage!).
2. **Track Hard Negatives separately:** A scam detector that screams "SCAM!" on every genuine SBI debit alert is useless. Maintain a dedicated 50-message **Hard-Negative Legitimate Banking Set** and optimize for low False Positive Rate alongside high Scam Recall.
3. **Measure Latency:** Log average end-to-end latency (`Rules + ONNX + FAISS` vs `+ LLM narration`) to prove real-time usability on standard hardware.

---

## 11. Known Limitations & Judge Q&A Prep

Judges award full Q&A marks (**15 Marks**) when you understand trade-offs instead of claiming perfection:

- **Q1: "Why didn't you just send the message to ChatGPT/Gemini with a system prompt?"**
  - *Answer:* Three reasons: (1) Raw LLMs don't decode QR payloads or validate `upi://pay` parameters and TRAI DLT headers deterministically; (2) Sending unredacted SMS messages leaks user OTPs and phone numbers to cloud servers; (3) Our hybrid engine still works offline with reproducible scores and cited RBI/CERT-In advisories.
- **Q2: "What happens if a scammer sends a clean image with stylized fonts or voice notes?"**
  - *Answer:* Heavily stylized fonts or low-contrast screenshots degrade Tesseract OCR accuracy. When OCR confidence is low or signals conflict, our Fusion Engine abstains (`UNCERTAIN`) and advises manual verification rather than giving false safety assurance. Audio/call transcription via Whisper is our planned V2 extension.
- **Q3: "Can a brand-new scam domain bypass your URL check?"**
  - *Answer:* If a scammer registers a clean-looking `.com` domain that doesn't mimic a known brand name, URL lexical rules alone may score low. That is why we combine URL forensics with our semantic ML classifier (which catches coercion/urgency intent) and sender-header mismatch checks.
- **Q4: "Does ScamShield store user messages?"**
  - *Answer:* No. Processing is stateless in memory, PII is masked via regex/Luhn checks before hitting the model or LLM adapter, and nothing is written to disk.