"""
SafeCircle - Python (Flask) backend for SafeCircle_MVP.html

What it does
  * Serves the website            GET  /
  * Scam checker                  POST /api/analyze      {"text": "...", "lang": "en|hi|ta|te|bn"}
      - uses Claude if ANTHROPIC_API_KEY is set, otherwise (or on any error)
        falls back to the same rule-based engine the HTML page uses
  * Family circle (5 slots)       GET/PUT /api/family
  * Do-Not-Scan contact list      GET/POST/DELETE /api/dns
  * Launch-notification signups   POST /api/subscribe
  * Also usable as a CLI:         python app.py --check "your message here" [--lang hi]

Run:
  pip install flask anthropic          # anthropic is optional
  export ANTHROPIC_API_KEY=sk-ant-...  # optional
  python app.py                        # http://127.0.0.1:5000
"""
import argparse
import json
import os
import re
import sqlite3
import sys
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

BASE_DIR = Path(__file__).parent
DB_PATH = BASE_DIR / "safecircle.db"

app = Flask(__name__, static_folder=str(BASE_DIR / "static"), static_url_path="/static")


# --------------------------------------------------------------------------
# Rule-based scam engine (port of the JavaScript CATEGORIES / localAnalyze)
# --------------------------------------------------------------------------
CATEGORIES = [
    {
        "key": "authority",
        "weight": 26,
        "patterns": [r"police", r"cbi\b", r"customs", r"income tax", r"\brbi\b", r"trai\b",
                     r"cyber ?crime", r"digital arrest", r"\bcourt\b", r"warrant", r"\bfir\b",
                     r"officer", r"inspector", r"enforcement directorate", r"\bed\b"],
        "reason_en": "Impersonates a government or police authority \u2014 real police, CBI, or income-tax officers never investigate or arrest someone over a phone or video call.",
        "reason_hi": "यह सरकारी या पुलिस अधिकारी होने का नाटक करता है — वास्तविक पुलिस या आयकर अधिकारी कभी भी फोन या वीडियो कॉल पर गिरफ्तार नहीं करते।",
    },
    {
        "key": "urgency",
        "weight": 16,
        "patterns": [r"immediately", r"within (the )?\d+\s?(hour|hr|minute|min)", r"right now",
                     r"urgent(ly)?", r"don'?t (disconnect|tell|hang up)", r"last warning",
                     r"before it'?s too late"],
        "reason_en": "Creates false urgency and pressure \u2014 a classic tactic used to stop you from pausing to think or calling a family member first.",
        "reason_hi": "झूठी तत्कालता और दबाव बनाता है — यह आपको सोचने या परिवार को फोन करने से रोकने का एक आम तरीका है।",
    },
    {
        "key": "money",
        "weight": 26,
        "patterns": [r"transfer", r"\bpay\b", r"deposit", r"processing fee", r"gst\b", r"customs duty",
                     r"\bfine\b", r"penalty", r"\bupi\b", r"\botp\b", r"bank details",
                     r"account number", r"card number", r"\bcvv\b", r"\bpin\b",
                     r"\brs\.?\s?\d", r"\u20b9\s?\d"],
        "reason_en": "Asks for money, an OTP, or bank details \u2014 no genuine authority, bank, or relative in an emergency needs this over a call or message.",
        "reason_hi": "पैसे, ओटीपी या बैंक विवरण मांगता है — कोई भी वास्तविक अधिकारी या बैंक इस तरह फोन पर यह नहीं मांगता।",
    },
    {
        "key": "prize",
        "weight": 20,
        "patterns": [r"lottery", r"\bwon\b", r"\bwinner\b", r"lucky draw", r"\bkbc\b",
                     r"claim your prize", r"congratulations"],
        "reason_en": "Promises a prize or lottery win you never entered \u2014 one of the most commonly reported scam patterns in India.",
        "reason_hi": "एक इनाम या लॉटरी जीतने का वादा करता है जिसमें आपने कभी भाग नहीं लिया था — यह भारत में सबसे आम घोटालों में से एक है।",
    },
    {
        "key": "remote",
        "weight": 30,
        "patterns": [r"anydesk", r"teamviewer", r"remote access", r"screen ?share",
                     r"quick support", r"install this app"],
        "reason_en": "Asks you to install a remote-access app or share your screen \u2014 this lets a scammer see and control your device, including banking apps.",
        "reason_hi": "रिमोट एक्सेस ऐप इंस्टॉल करने या स्क्रीन शेयर करने को कहता है — इससे ठग आपका फोन और बैंकिंग एप देख और नियंत्रित कर सकता है।",
    },
    {
        "key": "emotional",
        "weight": 20,
        "patterns": [r"don'?t tell", r"secret", r"hospital", r"accident", r"please hurry",
                     r"\bnani\b", r"\bdada\b", r"\bbeta\b", r"custody"],
        "reason_en": "Uses emotional pressure \u2014 a relative supposedly in danger, secrecy, urgency \u2014 to stop you from calling to check first.",
        "reason_hi": "भावनात्मक दबाव का इस्तेमाल करता है — ताकि आप पहले फोन करके जांच न कर सकें।",
    },
    {
        "key": "kyc",
        "weight": 24,
        "patterns": [r"\bkyc\b", r"aadhaar", r"pan card", r"sim (card )?(block|deactivat)",
                     r"account will be (blocked|closed|suspended)", r"electricity bill",
                     r"disconnect(ed)?"],
        "reason_en": "Claims your KYC, SIM, or account will be blocked unless you act now \u2014 banks and telecom companies never ask for this over a link in a message.",
        "reason_hi": "दावा करता है की आपका KYC या सिम बंद हो जाएगा — बैंक या टेलीकॉम कंपनियां कभी लिंक भेजकर यह नहीं मांगतीं।",
    },
    {
        "key": "phishing_link",
        "weight": 22,
        "patterns": [r"bit\.ly", r"tinyurl", r"click (the |this )?link", r"https?://"],
        "reason_en": "Includes an unfamiliar or shortened link and asks you to click it to 'update' something \u2014 a common way scammers steal login details.",
        "reason_hi": "इसमें एक अनजान लिंक पर क्लिक करके 'अपडेट' करने को कहा गया है — स्कैमर अक्सर इसी तरह लॉगिन चुराते हैं।",
    },
]

for _cat in CATEGORIES:
    _cat["regexes"] = [re.compile(p, re.IGNORECASE) for p in _cat["patterns"]]

NO_FLAGS_EN = "No request for money, OTP, or remote access was found in this message."
NO_FLAGS_HI = "इस संदेश में धन, OTP या रिमोट एक्सेस की कोई मांग नहीं मिली।"


def verdict_for(score: int) -> dict:
    if score >= 60:
        return {"label": "Likely Scam", "cls": "danger"}
    if score >= 30:
        return {"label": "Suspicious \u2014 Be Careful", "cls": "warn"}
    return {"label": "Likely Safe", "cls": "safe"}


def local_analyze(text: str, lang: str = "en") -> dict:
    matched = [c for c in CATEGORIES if any(r.search(text) for r in c["regexes"])]
    score = min(100, sum(c["weight"] for c in matched))
    if not matched and text.strip():
        score = 4

    if matched:
        reasons = [c["reason_hi"] if lang == "hi" else c["reason_en"] for c in matched]
        if lang not in ("en", "hi"):
            reasons.append("(Full translation for this language is coming soon in the live app \u2014 shown here in English.)")
    else:
        reasons = [NO_FLAGS_HI if lang == "hi" else NO_FLAGS_EN]

    return {"score": score, "verdict": verdict_for(score)["label"], "reasons": reasons,
            "engine": "local"}


# --------------------------------------------------------------------------
# Optional Claude-powered analysis (falls back to local engine on any failure)
# --------------------------------------------------------------------------
LANG_NAMES = {"en": "English", "hi": "Hindi", "ta": "Tamil", "te": "Telugu", "bn": "Bengali"}


def ai_analyze(text: str, lang: str = "en") -> dict:
    import anthropic  # imported lazily so the app runs without the package

    client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY
    system = (
        "You are SafeCircle's scam-detection engine for Indian elders. Analyze the message and "
        "respond ONLY with strict JSON, no markdown, no preamble, matching exactly this shape: "
        '{"score": <integer 0-100, likelihood this is a scam>, '
        '"verdict": "<one of: Likely Scam, Suspicious \u2014 Be Careful, Likely Safe>", '
        '"reasons": ["<short plain-language reason 1>", "<reason 2>", "<reason 3, optional>"]} '
        f"Write the verdict and reasons in {LANG_NAMES.get(lang, 'English')}. "
        "Keep each reason under 22 words, concrete, and easy for a non-technical elder to understand. "
        "Do not use technical jargon."
    )
    msg = client.messages.create(
        model=os.environ.get("SAFECIRCLE_MODEL", "claude-sonnet-4-6"),
        max_tokens=500,
        system=system,
        messages=[{"role": "user", "content": text}],
        timeout=10,
    )
    raw = "".join(b.text for b in msg.content if b.type == "text")
    parsed = json.loads(re.sub(r"```json|```", "", raw).strip())
    if not isinstance(parsed.get("score"), (int, float)) or not isinstance(parsed.get("reasons"), list):
        raise ValueError("unexpected AI response shape")
    parsed["score"] = int(max(0, min(100, parsed["score"])))
    parsed["engine"] = "claude"
    return parsed


def analyze(text: str, lang: str = "en") -> dict:
    result = None
    if os.environ.get("ANTHROPIC_API_KEY"):
        try:
            result = ai_analyze(text, lang)
        except Exception as exc:  # network, quota, bad JSON ... -> offline fallback
            app.logger.warning("AI analysis failed, using local engine: %s", exc)
    if result is None:
        result = local_analyze(text, lang)

    cls = verdict_for(result["score"])["cls"]
    result["level"] = cls
    # Same behaviour as the page: a "danger" verdict alerts the family circle
    if cls == "danger":
        members = get_family_members() or ["Mom", "Dad", "Uncle Raj"]
        result["family_alert"] = {"notified": members}
    return result


# --------------------------------------------------------------------------
# SQLite storage (family circle, do-not-scan list, email signups)
# --------------------------------------------------------------------------
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS family (
                slot INTEGER PRIMARY KEY CHECK (slot BETWEEN 0 AND 4),
                name TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS do_not_scan (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                contact TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS subscribers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        if conn.execute("SELECT COUNT(*) FROM family").fetchone()[0] == 0:
            defaults = ["Mom", "Dad", "", "", ""]  # same starting circle as the page
            conn.executemany("INSERT INTO family (slot, name) VALUES (?, ?)", list(enumerate(defaults)))


def get_family_members() -> list:
    with db() as conn:
        rows = conn.execute("SELECT name FROM family ORDER BY slot").fetchall()
    return [r["name"] for r in rows if r["name"].strip()]


EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------
@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.post("/api/analyze")
def api_analyze():
    data = request.get_json(silent=True) or {}
    text = (data.get("text") or "").strip()
    lang = data.get("lang", "en")
    if not text:
        return jsonify(error="text is required"), 400
    if len(text) > 5000:
        return jsonify(error="text too long (max 5000 characters)"), 413
    return jsonify(analyze(text, lang))


@app.get("/api/family")
def api_family_get():
    with db() as conn:
        rows = conn.execute("SELECT slot, name FROM family ORDER BY slot").fetchall()
    return jsonify([{"slot": r["slot"], "name": r["name"]} for r in rows])


@app.put("/api/family")
def api_family_put():
    """Body: {"members": ["Mom", "Dad", "", "", ""]}  (up to 5 names)"""
    members = (request.get_json(silent=True) or {}).get("members")
    if not isinstance(members, list) or len(members) > 5:
        return jsonify(error="members must be a list of up to 5 names"), 400
    members = [str(m).strip()[:60] for m in members] + [""] * (5 - len(members))
    with db() as conn:
        conn.executemany("UPDATE family SET name = ? WHERE slot = ?",
                         [(name, slot) for slot, name in enumerate(members)])
    return jsonify(ok=True, members=members)


@app.get("/api/dns")
def api_dns_list():
    with db() as conn:
        rows = conn.execute("SELECT id, contact FROM do_not_scan ORDER BY id").fetchall()
    return jsonify([{"id": r["id"], "contact": r["contact"]} for r in rows])


@app.post("/api/dns")
def api_dns_add():
    contact = ((request.get_json(silent=True) or {}).get("contact") or "").strip()[:80]
    if not contact:
        return jsonify(error="contact is required"), 400
    with db() as conn:
        conn.execute("INSERT OR IGNORE INTO do_not_scan (contact) VALUES (?)", (contact,))
    return jsonify(ok=True), 201


@app.delete("/api/dns/<int:item_id>")
def api_dns_remove(item_id):
    with db() as conn:
        conn.execute("DELETE FROM do_not_scan WHERE id = ?", (item_id,))
    return jsonify(ok=True)


@app.post("/api/subscribe")
def api_subscribe():
    email = ((request.get_json(silent=True) or {}).get("email") or "").strip().lower()
    if not EMAIL_RE.match(email):
        return jsonify(error="invalid email"), 400
    with db() as conn:
        conn.execute("INSERT OR IGNORE INTO subscribers (email) VALUES (?)", (email,))
    return jsonify(ok=True)


# --------------------------------------------------------------------------
# Entry point (web server or one-off CLI check)
# --------------------------------------------------------------------------
if __name__ == "__main__":
    init_db()
    parser = argparse.ArgumentParser(description="SafeCircle server / scam checker")
    parser.add_argument("--check", metavar="TEXT", help="analyze a message from the command line and exit")
    parser.add_argument("--lang", default="en", choices=sorted(LANG_NAMES))
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    if args.check:
        out = analyze(args.check, args.lang)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        sys.exit(0)

    app.run(host="127.0.0.1", port=args.port, debug=False)
