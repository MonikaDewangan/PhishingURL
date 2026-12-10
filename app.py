import os
import pickle
import ipaddress
from urllib.parse import urlparse

import pandas as pd
import streamlit as st
import extra_streamlit_components as stx
from sklearn.ensemble import RandomForestClassifier

st.set_page_config(
    page_title="SafeLink | Phishing Website Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

FEATURE_COLUMNS = [
    "having_IP_Address", "URL_Length", "Shortining_Service",
    "having_At_Symbol", "double_slash_redirecting", "Prefix_Suffix",
    "having_Sub_Domain", "SSLfinal_State", "Domain_registeration_length",
    "Favicon", "port", "HTTPS_token", "Request_URL", "URL_of_Anchor",
    "Links_in_tags", "SFH", "Submitting_to_email", "Abnormal_URL",
    "Redirect", "on_mouseover", "RightClick", "popUpWidnow", "Iframe",
    "age_of_domain", "DNSRecord", "web_traffic", "Page_Rank",
    "Google_Index", "Links_pointing_to_page", "Statistical_report"
]


st.markdown("""
<style>
.main {background-color: #f7f9fc;}
.block-container {padding-top: 2rem; padding-bottom: 3rem;}
.hero {padding: 1.5rem 1.8rem; border-radius: 18px;
       background: linear-gradient(115deg,#102a43,#176b87); color: white;
       margin-bottom: 1.2rem;}
.hero h1 {color:white; margin-bottom:.3rem;}
.hero p {color:#e6f4f7; margin:0;}
.notice {padding: 1rem; border-radius: 12px; background:#fff4e5;
         border:1px solid #ffcc80; color:#754c00;}
.metric-card {padding:1rem; border-radius:12px; background:white;
              border:1px solid #e6eaf0;}
</style>
""", unsafe_allow_html=True)

cookie_manager = stx.CookieManager(key="safelink_cookie_manager")

def get_cookie_value(key):
    try:
        return cookie_manager.get(key)
    except Exception:
        return None

def load_model():
    model_path = "phishing_model.pkl"
    if not os.path.exists(model_path):
        return None, (
            "Model file not found. Run the training notebook first and place "
            "`phishing_model.pkl` in the same folder as `app.py`."
        )
    try:
        with open(model_path, "rb") as f:
            bundle = pickle.load(f)  # Only load a model file you created/trust.
        model = bundle.get("model") if isinstance(bundle, dict) else bundle
        columns = bundle.get("feature_columns") if isinstance(bundle, dict) else None
        if columns is None:
            columns = FEATURE_COLUMNS
        if list(columns) != FEATURE_COLUMNS:
            return None, (
                "The model's feature columns do not match this app's 30-feature "
                "dataset schema. Retrain/export the model using the supplied notebook."
            )
        if not isinstance(model, RandomForestClassifier):
            return None, (
                "The loaded model is not a Random Forest. In the notebook's "
                "saving cell, set `best_model = forest` and save that model."
            )
        return (model, list(columns)), None
    except Exception as e:
        return None, f"Could not load the model: {e}"

loaded, model_error = load_model()

with st.sidebar:
    st.title("🛡️ SafeLink")
    st.caption("Phishing Website Detection")
    st.markdown("---")
    st.subheader("Project")
    st.write("Machine-learning demonstration using a Random Forest classifier.")
    st.write("Input: one website URL. Features are extracted automatically where possible.")
    st.markdown("---")
    st.caption("This academic demo does not browse, open, or verify the submitted website.")

st.markdown("""
<div class="hero">
  <h1>🛡️ SafeLink</h1>
  <p>Phishing Website Detection System · Random Forest Classifier</p>
</div>
""", unsafe_allow_html=True)

# Cookie consent: this stores the user's preference in a browser cookie.
# It does not read, collect, or transmit the website's own cookies.
cookie_choice = get_cookie_value("safelink_cookie_consent")
if cookie_choice is None:
    with st.container(border=True):
        st.subheader("🍪 Cookie preferences")
        st.write(
            "SafeLink uses a small browser cookie only to remember your consent "
            "choice. It does not collect the cookies belonging to websites you enter."
        )
        c1, c2 = st.columns([1, 1])
        with c1:
            if st.button("Accept", type="primary", use_container_width=True):
                cookie_manager.set("safelink_cookie_consent", "accepted", key="accept_cookie")
                st.rerun()
        with c2:
            if st.button("Decline", use_container_width=True):
                cookie_manager.set("safelink_cookie_consent", "declined", key="decline_cookie")
                st.rerun()
else:
    st.caption(f"Cookie preference: **{cookie_choice.title()}** · Change by clearing this site's browser cookies.")

st.markdown("### Check a website")
st.markdown(
    '<div class="notice"><b>Safety reminder:</b> A URL may look suspicious. '
    'Do not open the link or enter personal information while checking it.</div>',
    unsafe_allow_html=True
)

url = st.text_input(
    "Paste the website URL (for reference)",
    placeholder="https://example.com/login",
    help="Paste a complete website address beginning with http:// or https://."
)

st.caption(
    "Paste one URL only. SafeLink automatically extracts URL-based indicators. "
    "Some page-level and reputation features cannot be measured without visiting "
    "the website or using external reputation services, so those are marked as unknown."
)

def valid_url(value):
    try:
        parsed = urlparse(value.strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def extract_model_features(value):
    """Build the model's 30-column input from a URL, without asking the user for features.

    URL-derived indicators are calculated locally. Page-content and reputation
    indicators that cannot be known from the URL alone are set to neutral/unknown (0).
    """
    import re
    import socket
    from urllib.parse import urlparse

    parsed = urlparse(value.strip())
    host = (parsed.hostname or "").lower()
    full_url = value.strip()
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    # This dataset encodes most indicators as -1 (suspicious), 0 (unknown), 1 (benign).
    features = {name: 0 for name in FEATURE_COLUMNS}
    features["having_IP_Address"] = -1 if is_ip else 1
    length = len(full_url)
    features["URL_Length"] = 1 if length < 54 else (0 if length <= 75 else -1)
    shorteners = ("bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly")
    features["Shortining_Service"] = -1 if any(s in host for s in shorteners) else 1
    features["having_At_Symbol"] = -1 if "@" in full_url else 1
    features["double_slash_redirecting"] = -1 if "//" in full_url[full_url.find(":") + 3:] else 1
    features["Prefix_Suffix"] = -1 if "-" in host else 1
    dot_count = host.count(".")
    features["having_Sub_Domain"] = -1 if dot_count >= 3 else (0 if dot_count == 2 else 1)
    features["SSLfinal_State"] = 1 if parsed.scheme == "https" else -1
    try:
        port = parsed.port
        features["port"] = -1 if port not in (None, 80, 443) else 1
    except ValueError:
        features["port"] = -1
    features["HTTPS_token"] = -1 if "https" in host else 1

    # DNS existence can be checked without loading the page.
    try:
        socket.getaddrinfo(host, None)
        features["DNSRecord"] = 1
    except Exception:
        features["DNSRecord"] = -1

    # The remaining fields need page HTML, redirects, WHOIS/domain-age,
    # traffic/rank or reputation data. Keep them unknown rather than fabricate them.
    return pd.DataFrame([[features[c] for c in FEATURE_COLUMNS]], columns=FEATURE_COLUMNS)

def warning_dialog():
    # Alert is displayed before the user can run the model.
    @st.dialog("⚠️ Security warning")
    def _dialog():
        st.warning("This link may look suspicious. Do not open it or share sensitive information.")
        st.write("SafeLink will only evaluate the feature values you provide; it will not visit the website.")
        if st.button("I understand — continue", type="primary", use_container_width=True):
            st.session_state["warning_acknowledged"] = True
            st.rerun()
    _dialog()

if "warning_acknowledged" not in st.session_state:
    st.session_state["warning_acknowledged"] = False

if st.button("⚠️ Show safety alert before checking", use_container_width=False):
    warning_dialog()

st.markdown("---")
if model_error:
    st.error(model_error)
else:
    st.success("Random Forest model loaded successfully.")

submitted = st.button(
    "🔍 Analyse URL with Random Forest",
    type="primary",
    use_container_width=True,
)

if submitted:
    if not url.strip() or not valid_url(url):
        st.error("Please enter a valid URL beginning with http:// or https://.")
        st.session_state.pop("analysis_result", None)
    elif not st.session_state.get("warning_acknowledged", False):
        st.error("Please read and acknowledge the security alert before checking.")
        warning_dialog()
    elif loaded is None:
        st.error("The Random Forest model is not ready. Check the model file above.")
        st.session_state.pop("analysis_result", None)
    else:
        model, columns = loaded
        input_df = extract_model_features(url)[columns]
        prediction = int(model.predict(input_df)[0])
        probabilities = model.predict_proba(input_df)[0]
        classes = list(model.classes_)
        phishing_probability = (
            float(probabilities[classes.index(1)]) if 1 in classes else 0.0
        )
        legitimate_probability = (
            float(probabilities[classes.index(0)]) if 0 in classes else 0.0
        )

        risk_percent = phishing_probability * 100
        if risk_percent < 30:
            risk_level = "LOW"
            risk_message = "The model estimates a lower phishing risk. Still check the website carefully."
            prediction_label = "LEGITIMATE"
        elif risk_percent < 70:
            risk_level = "MODERATE"
            risk_message = "The model has detected some suspicious indicators. Be cautious and avoid sharing sensitive information."
            prediction_label = "SUSPICIOUS — use caution"
        else:
            risk_level = "HIGH"
            risk_message = "The model estimates a high phishing risk. Do not open the link or enter personal information."
            prediction_label = "PHISHING"

        # Keep the analysis in session state so it remains visible after
        # the user acknowledges/dismisses the high-risk alert dialog.
        st.session_state["analysis_result"] = {
            "url": url,
            "phishing_probability": phishing_probability,
            "legitimate_probability": legitimate_probability,
            "risk_percent": risk_percent,
            "risk_level": risk_level,
            "risk_message": risk_message,
            "prediction_label": prediction_label,
        }
        st.session_state["high_risk_alert_acknowledged"] = False

# Render the saved analysis on every rerun, including after the alert popup closes.
result = st.session_state.get("analysis_result")
if result:
    st.markdown("---")
    st.subheader("Analysis result")
    st.write("Submitted URL:", result["url"])

    if result["risk_level"] == "LOW":
        st.success("✅ Prediction: LEGITIMATE")
    elif result["risk_level"] == "MODERATE":
        st.warning("⚠️ Prediction: SUSPICIOUS — use caution")
    else:
        st.error("🚨 Prediction: PHISHING")

    if (
        result["risk_level"] == "HIGH"
        and not st.session_state.get("high_risk_alert_acknowledged", False)
    ):
        @st.dialog("🚨 High-risk phishing alert")
        def phishing_result_alert():
            st.error("This URL has a high estimated phishing risk.")
            st.warning("Do not open the link or enter passwords, banking details, or personal information.")
            if st.button("I Understand", type="primary", use_container_width=True):
                st.session_state["high_risk_alert_acknowledged"] = True
                st.rerun()
        phishing_result_alert()

    st.markdown("### Website risk assessment")
    risk_col, level_col = st.columns([1, 1])
    with risk_col:
        st.metric("Estimated phishing risk", f'{result["risk_percent"]:.1f}%')
        st.progress(min(max(result["phishing_probability"], 0.0), 1.0))
    with level_col:
        st.metric("Risk level", result["risk_level"])
        st.write(result["risk_message"])

    m1, m2 = st.columns(2)
    m1.metric("Suspicious / phishing score", f'{result["phishing_probability"]:.1%}')
    m2.metric("Legitimate score", f'{result["legitimate_probability"]:.1%}')

    st.caption(
        "Risk bands used in this demo: Low = below 30%, Moderate = 30% to below 70%, "
        "High = 70% or above. These are display thresholds, not certified security "
        "standards. Scores are Random Forest estimates based on automatically extracted "
        "URL indicators plus unknown values for page-level features. This app does not "
        "visit or scan the URL. A low score does not guarantee safety."
    )

st.markdown("---")
with st.expander("About cookie handling"):
    st.write(
        "SafeLink stores only your Accept/Decline preference in a browser cookie. "
        "It does not access or copy cookies from the URL you submit, and it does not "
        "send that URL to an external scanning service. Cookie consent is optional."
    )
with st.expander("Project limitations"):
    st.write(
        "- The model was trained on 30 numeric website features; SafeLink now extracts URL-based indicators automatically.\n"
        "- Page behaviour, domain age, traffic and reputation indicators are unknown because this app does not crawl the website or query paid reputation services.\n"
        "- Predictions are therefore an academic demonstration and may be less reliable than predictions made with all 30 verified features.\n"
        "- A Legitimate result does not guarantee that a website is safe.\n"
        "- Use the app for academic demonstration, not as a production security tool."
    )

st.caption("SafeLink · Academic phishing-detection project")
