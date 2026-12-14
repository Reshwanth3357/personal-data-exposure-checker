import os
import re
import json
from datetime import datetime
import streamlit as st

try:
    from google import genai
    HAS_GENAI = True
except ImportError:
    HAS_GENAI = False

st.set_page_config(
    page_title="PrivGuard | Pre-Publish Exposure Firewall",
    page_icon="🛡️",
    layout="wide",
)

if "profile_vault" not in st.session_state:
    st.session_state.profile_vault = {
        "full_name": "Aarav Sharma",
        "phone": "+91-9876543210",
        "email": "aarav.sharma@example.com",
        "home_address": "Flat 402, Greenview Apartments, Benz Circle",
        "city": "Vijayawada",
        "college": "KL University",
        "dob": "14-08-2004",
    }

if "remembered_items" not in st.session_state:
    st.session_state.remembered_items = ["KL University"]

if "exposed_history" not in st.session_state:
    st.session_state.exposed_history = [
        {"fact": "Lives in Vijayawada", "category": "Location", "source": "Past Post #1"}
    ]

if "posts" not in st.session_state:
    st.session_state.posts = [
        {
            "author": "Aarav Sharma",
            "time": "2 hours ago",
            "content": "Excited to start my final semester project in Vijayawada! Coffee + coding all day.",
            "status": "Exposed (1 clue)",
            "badge_color": "orange",
        },
        {
            "author": "Aarav Sharma",
            "time": "Yesterday",
            "content": "Representing KL University at the national hackathon this weekend!",
            "status": "Remembered",
            "badge_color": "blue",
        },
    ]

if "pending_review" not in st.session_state:
    st.session_state.pending_review = None


def run_rule_engine(text: str, vault: dict, remembered: list, history: list) -> dict:
    findings = []
    redacted_text = text
    lower_remembered = [r.lower().strip() for r in remembered]

    def is_remembered(val: str) -> bool:
        return val.lower().strip() in lower_remembered

    patterns = [
        ("Phone Number", r"(\+91[\-\s]?)?[6-9]\d{9}|\+?\d[\d\-\s]{8,14}\d", "High", "[PHONE REDACTED]"),
        ("Email Address", r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", "Medium", "[EMAIL REDACTED]"),
        ("Aadhaar / 12-Digit ID", r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "Critical", "[ID REDACTED]"),
        ("PAN Card Pattern", r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "Critical", "[PAN REDACTED]"),
        ("API Key / Secret", r"\b(sk-[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16})\b", "Critical", "[SECRET REDACTED]"),
    ]

    for label, pattern, severity, mask in patterns:
        for match in re.finditer(pattern, text):
            matched_str = match.group(0)
            if not is_remembered(matched_str):
                findings.append({
                    "item": matched_str,
                    "type": f"Direct PII ({label})",
                    "severity": severity,
                    "reason": f"Exposes a {label.lower()} publicly, enabling spam, SIM/account takeover, or doxxing."
                })
                redacted_text = redacted_text.replace(matched_str, mask)

    vault_checks = [
        ("Home Address", vault.get("home_address", ""), "Critical", "[ADDRESS REDACTED]"),
        ("Date of Birth", vault.get("dob", ""), "High", "[DOB REDACTED]"),
        ("Phone Number", vault.get("phone", ""), "High", "[PHONE REDACTED]"),
        ("Personal Email", vault.get("email", ""), "Medium", "[EMAIL REDACTED]"),
        ("City", vault.get("city", ""), "Low", "[CITY REDACTED]"),
        ("College / Org", vault.get("college", ""), "Low", "[ORG REDACTED]"),
    ]

    for label, val, severity, mask in vault_checks:
        if val and val.lower() in text.lower() and not is_remembered(val):
            if not any(f["item"].lower() == val.lower() for f in findings):
                findings.append({
                    "item": val,
                    "type": f"Profile Vault Leak ({label})",
                    "severity": severity,
                    "reason": f"Matches your private '{label}' stored in your Profile Vault."
                })
                redacted_text = re.sub(re.escape(val), mask, redacted_text, flags=re.IGNORECASE)

    travel_keywords = ["out of town", "going to", "trip to", "vacation", "away for", "leaving for", "empty flat", "nobody home", "flight to"]
    detected_travel = [kw for kw in travel_keywords if kw in text.lower()]

    correlation_warning = ""
    if detected_travel:
        findings.append({
            "item": detected_travel[0],
            "type": "Contextual Leak (Travel / Empty Home)",
            "severity": "High",
            "reason": "Signals that you are away from home right now."
        })
        redacted_text = re.sub(re.escape(detected_travel[0]), "[TRAVEL PLANS HIDDEN]", redacted_text, flags=re.IGNORECASE)

        past_locations = [h["fact"] for h in history if h["category"] == "Location"]
        if past_locations:
            correlation_warning = (
                f"⚠️ CROSS-POST CORRELATION ALERT: You already exposed '{past_locations[0]}' in an earlier post. "
                f"Combining that with your current travel update tells strangers your home in {vault.get('city', 'your city')} is unattended!"
            )

    score_map = {"Low": 15, "Medium": 35, "High": 65, "Critical": 90}
    risk_score = min(100, sum(score_map.get(f["severity"], 20) for f in findings) + (20 if correlation_warning else 0))

    return {
        "risk_score": risk_score,
        "findings": findings,
        "correlation_warning": correlation_warning,
        "redacted_text": redacted_text,
        "engine": "Hybrid Rule + Vault Correlation Engine"
    }


def analyze_post(text: str, api_key: str) -> dict:
    vault = st.session_state.profile_vault
    remembered = st.session_state.remembered_items
    history = st.session_state.exposed_history

    base_result = run_rule_engine(text, vault, remembered, history)

    if api_key and HAS_GENAI:
        try:
            client = genai.Client(api_key=api_key)
            prompt = f"""
You are a real-time social media privacy firewall. Analyze this draft post before it is published.

USER PROFILE VAULT (Private info): {json.dumps(vault)}
PAST EXPOSED FACTS IN EARLIER POSTS: {json.dumps(history)}
REMEMBERED / APPROVED PUBLIC ITEMS (Do NOT flag these alone): {json.dumps(remembered)}
DRAFT POST TO CHECK: "{text}"

Find any NEW direct PII or indirect contextual leaks (travel dates, empty house, daily routine, family details, financial hints) that are NOT in the Remembered list. Also check if combining this draft with PAST EXPOSED FACTS creates a dangerous correlation.

Return ONLY valid JSON with keys:
- "risk_score": integer 0-100
- "correlation_warning": string (empty if none)
- "findings": list of objects with keys "item" (exact substring from post), "type", "severity" ("Low"|"Medium"|"High"|"Critical"), "reason"
- "redacted_text": string (the draft post with sensitive parts replaced cleanly by [REDACTED] tags)
"""
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            raw = response.text.strip()
            if raw.startswith("```"):
                raw = re.sub(r"^```[a-zA-Z]*\n|\n```$", "", raw)
            ai_data = json.loads(raw)
            ai_data["engine"] = "Gemini AI + Profile Vault Engine"
            return ai_data
        except Exception as e:
            base_result["engine"] += f" (AI fallback: {e})"

    return base_result


with st.sidebar:
    st.title("🛡️ PrivGuard Vault")
    st.caption("Your local privacy profile & memory state")

    api_key = st.text_input("Gemini API Key (Optional)", type="password", help="Leave blank to use built-in Hybrid Rule Engine")

    exposed_count = len(st.session_state.exposed_history)
    meter_pct = min(100, exposed_count * 25)
    st.subheader("📊 Cumulative Exposure")
    st.progress(meter_pct / 100)
    st.write(f"**{exposed_count} public clue(s)** currently active across your timeline.")

    with st.expander("🔐 Edit Private Profile Vault", expanded=False):
        for k in list(st.session_state.profile_vault.keys()):
            st.session_state.profile_vault[k] = st.text_input(
                k.replace("_", " ").title(),
                value=st.session_state.profile_vault[k],
                key=f"vault_{k}"
            )

    with st.expander("✅ Remembered (Approved Public Info)", expanded=True):
        st.caption("Items here won't trigger repeat alerts.")
        if st.session_state.remembered_items:
            for idx, item in enumerate(st.session_state.remembered_items):
                col_a, col_b = st.columns([4, 1])
                col_a.write(f"• `{item}`")
                if col_b.button("✖", key=f"rem_del_{idx}", help="Forget this item"):
                    st.session_state.remembered_items.pop(idx)
                    st.rerun()
        else:
            st.write("_None yet_")

    with st.expander("🗂️ Past Exposed Clues (Memory)", expanded=True):
        for h in st.session_state.exposed_history:
            st.write(f"• **{h['category']}**: {h['fact']} _({h['source']})_")


st.title("🛡️ PrivGuard — Real-Time Social Posting Firewall")
st.write("Write a post below. Our pre-publish interceptor checks your **Profile Vault**, **Past Posts**, and **Remembered List** before anything goes live.")

st.markdown("**⚡ Quick Demo Scenarios (Click to auto-fill):**")
c1, c2, c3, c4 = st.columns(4)
if c1.button("1️⃣ Direct Phone + Address Leak"):
    st.session_state.draft_input = "Anyone near Flat 402, Greenview Apartments, Benz Circle? Call me on +91-9876543210!"
if c2.button("2️⃣ Intentional Share (Test 'Remember')"):
    st.session_state.draft_input = "Reach out to me for internship collabs at aarav.sharma@example.com!"
if c3.button("3️⃣ Cross-Post Travel Correlation"):
    st.session_state.draft_input = "Super excited! Heading out of town for a 5-day Goa trip tonight, nobody home!"
if c4.button("4️⃣ Completely Safe Post"):
    st.session_state.draft_input = "Just finished building our cybersecurity hackathon prototype in Python. Loving the learning curve!"

draft_text = st.text_area(
    "What's on your mind?",
    key="draft_input",
    height=100,
    placeholder="Type your social media post here..."
)

if st.button("🚀 Publish Post", type="primary"):
    if not draft_text.strip():
        st.warning("Please type something before posting.")
    else:
        analysis = analyze_post(draft_text.strip(), api_key)
        if not analysis["findings"] and not analysis["correlation_warning"]:
            st.session_state.posts.insert(0, {
                "author": st.session_state.profile_vault["full_name"],
                "time": "Just now",
                "content": draft_text.strip(),
                "status": "Clean ✅",
                "badge_color": "green",
            })
            st.success("✅ No personal data exposure detected! Post published cleanly.")
            st.rerun()
        else:
            st.session_state.pending_review = {
                "original_text": draft_text.strip(),
                "analysis": analysis,
            }

if st.session_state.pending_review:
    pending = st.session_state.pending_review
    res = pending["analysis"]

    st.markdown("---")
    st.error(f"🚨 **PRE-PUBLISH PRIVACY ALERT** — Exposure Risk Score: **{res['risk_score']}/100**  |  _({res['engine']})_")

    if res.get("correlation_warning"):
        st.warning(res["correlation_warning"])

    st.markdown("#### 🔍 Detected Personal Data & Contextual Clues:")
    for f in res["findings"]:
        st.markdown(f"- **`{f['item']}`** — *{f['type']}* (**{f['severity']} Risk**): {f['reason']}")

    st.info(f"**Preview if you click 'Remove (Auto-Redact)':**\n\n> {res['redacted_text']}")

    st.markdown("#### Choose how you want to handle this post:")
    b1, b2, b3, b4 = st.columns([2, 2, 2, 1])

    if b1.button("✂️ Remove (Redact & Post)", type="primary", use_container_width=True):
        st.session_state.posts.insert(0, {
            "author": st.session_state.profile_vault["full_name"],
            "time": "Just now",
            "content": res["redacted_text"],
            "status": "Redacted 🛡️",
            "badge_color": "green",
        })
        st.session_state.pending_review = None
        st.rerun()

    if b2.button("⚠️ Keep (Post Anyway)", use_container_width=True):
        for f in res["findings"]:
            st.session_state.exposed_history.append({
                "fact": f["item"],
                "category": f["type"],
                "source": f"Post at {datetime.now().strftime('%H:%M')}",
            })
        st.session_state.posts.insert(0, {
            "author": st.session_state.profile_vault["full_name"],
            "time": "Just now",
            "content": pending["original_text"],
            "status": f"Kept ({len(res['findings'])} exposed)",
            "badge_color": "orange",
        })
        st.session_state.pending_review = None
        st.rerun()

    if b3.button("🧠 Remember (Always Allow)", use_container_width=True):
        for f in res["findings"]:
            if f["item"] not in st.session_state.remembered_items:
                st.session_state.remembered_items.append(f["item"])
            st.session_state.exposed_history.append({
                "fact": f["item"],
                "category": "Remembered Public Fact",
                "source": "User Approved",
            })
        st.session_state.posts.insert(0, {
            "author": st.session_state.profile_vault["full_name"],
            "time": "Just now",
            "content": pending["original_text"],
            "status": "Remembered 🧠",
            "badge_color": "blue",
        })
        st.session_state.pending_review = None
        st.rerun()

    if b4.button("Cancel", use_container_width=True):
        st.session_state.pending_review = None
        st.rerun()

st.markdown("---")
st.subheader("📱 Live Social Timeline")

for post in st.session_state.posts:
    with st.container(border=True):
        top_l, top_r = st.columns([4, 1])
        top_l.markdown(f"**{post['author']}** · _{post['time']}_")
        top_r.markdown(f":{post['badge_color']}[**{post['status']}**]")
        st.write(post["content"])
