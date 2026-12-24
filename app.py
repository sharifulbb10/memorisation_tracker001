import hashlib
import secrets
import time

import psycopg
import requests
import streamlit as st
from psycopg.rows import dict_row
from streamlit_cookies_controller import CookieController

st.set_page_config(page_title="Memorisation Tracker", page_icon="🧠", layout="centered")

st.markdown(
    """<style>
.block-container { max-width: 720px; padding-top: 2rem; }
.dots { font-size: 1.6rem; letter-spacing: .35rem; color: #0f9d76; }
</style>""",
    unsafe_allow_html=True,
)


@st.cache_resource
def ensure_session_table():
    """The login code needs this table in the new database. Runs once."""
    with psycopg.connect(st.secrets["DATABASE_URL"]) as c:
        c.execute("""CREATE TABLE IF NOT EXISTS app_sessions (
            token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT,
            expires_at TIMESTAMPTZ NOT NULL)""")


ensure_session_table()

# ---------- Login (Neon Auth, email + password) ----------
AUTH_URL = st.secrets["NEON_AUTH_URL"].rstrip("/")
APP_ORIGIN = st.secrets.get("APP_ORIGIN", "http://localhost:8501").rstrip("/")


def auth_call(path, payload):
    """POST to the Neon Auth REST API. Returns (json, error_message)."""
    try:
        body = dict(payload)
        if path == "sign-up/email":
            body["callbackURL"] = APP_ORIGIN  # only sign-up needs it
        r = requests.post(
            f"{AUTH_URL}/{path}",
            json=body,
            headers={"Origin": APP_ORIGIN},
            timeout=15,
        )
    except requests.RequestException:
        return None, "Could not reach the sign-in service. Try again."
    try:
        data = r.json()
    except ValueError:
        data = {}
    if not r.ok:
        msg = (data or {}).get("message") or f"Request failed ({r.status_code})"
        if "callback" in msg.lower() or "origin" in msg.lower():
            msg += f" (app origin sent: {APP_ORIGIN})"
        return None, msg
    return data, None


def db():
    return psycopg.connect(st.secrets["DATABASE_URL"])


COOKIE_NAME = "memo_session"
SESSION_DAYS = 30
cookies = CookieController()


def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_login_session(email, name):
    """Store a hashed random token in the DB; the raw token goes in the browser cookie."""
    token = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("DELETE FROM app_sessions WHERE expires_at < now()")
        c.execute(
            """INSERT INTO app_sessions (token_hash, email, name, expires_at)
               VALUES (%s, %s, %s, now() + make_interval(days => %s))""",
            (_hash(token), email, name, SESSION_DAYS),
        )
    return token


def current_token():
    """Read the login token: from the request if the server sees it, else from the browser."""
    return st.context.cookies.get(COOKIE_NAME) or cookies.get(COOKIE_NAME)


def restore_login_session():
    token = current_token()
    if not token:
        return None
    with db() as c:
        return c.execute(
            "SELECT email, name FROM app_sessions WHERE token_hash=%s AND expires_at > now()",
            (_hash(token),),
        ).fetchone()


def logout():
    token = current_token()
    if token:
        with db() as c:
            c.execute("DELETE FROM app_sessions WHERE token_hash=%s", (_hash(token),))
    cookies.remove(COOKIE_NAME)
    st.session_state.clear()
    time.sleep(0.6)  # let the browser clear the cookie before rerunning
    st.rerun()


if "auth_user" not in st.session_state:
    restored = restore_login_session()
    if restored:
        st.session_state.auth_user = {"email": restored[0], "name": restored[1]}

if st.secrets.get("DEBUG", False):
    st.sidebar.caption(
        f"DEBUG server cookies: {list(st.context.cookies.keys())} | "
        f"browser cookies: {list((cookies.getAll() or {}).keys())} | "
        f"{COOKIE_NAME} found: {bool(current_token())}"
    )


if "auth_user" not in st.session_state:
    st.title("Memorisation Tracker")
    tab_in, tab_up, tab_ver = st.tabs(["Sign in", "Sign up", "Verify email"])

    with tab_in:
        with st.form("signin"):
            email = st.text_input("Email")
            pw = st.text_input("Password", type="password")
            if st.form_submit_button("Sign in", use_container_width=True):
                data, err = auth_call("sign-in/email", {"email": email, "password": pw})
                if err:
                    st.error(err)
                    if "verif" in err.lower():
                        st.info("Open the Verify email tab to get a code.")
                elif data and data.get("user"):
                    u = data["user"]
                    token = create_login_session(u["email"], u.get("name"))
                    cookies.set(COOKIE_NAME, token, max_age=SESSION_DAYS * 24 * 3600)
                    st.session_state.auth_user = u
                    time.sleep(0.6)  # give the browser time to store the cookie
                    st.rerun()
                else:
                    st.error("Sign-in failed. Check your email and password.")

    with tab_up:
        with st.form("signup"):
            name = st.text_input("Name")
            email = st.text_input("Email", key="su_email")
            pw = st.text_input("Password (8+ characters)", type="password", key="su_pw")
            if st.form_submit_button("Create account", use_container_width=True):
                if len(pw) < 8:
                    st.error("Password must be at least 8 characters.")
                else:
                    data, err = auth_call(
                        "sign-up/email", {"name": name, "email": email, "password": pw}
                    )
                    if err:
                        st.error(err)
                    else:
                        st.success(
                            "Account created. Open the Verify email tab to get your "
                            "code, then use the Sign in tab."
                        )
    with tab_ver:
        st.caption("Get a 6-digit code by email, then enter it below.")
        v_email = st.text_input("Email", key="v_email")
        if st.button("Send code", use_container_width=True):
            _, err = auth_call(
                "email-otp/send-verification-otp",
                {"email": v_email, "type": "email-verification"},
            )
            if err:
                st.error(err)
            else:
                st.success("If that account exists, a code was sent. Check spam too.")
        v_code = st.text_input("Verification code", key="v_code")
        if st.button("Verify", type="primary", use_container_width=True):
            _, err = auth_call(
                "email-otp/verify-email", {"email": v_email, "otp": v_code.strip()}
            )
            if err:
                st.error(err)
            else:
                st.success("Email verified. Go to the Sign in tab.")
    st.stop()

auth_user = st.session_state.auth_user
user_email = auth_user["email"]
user_name = auth_user.get("name") or user_email


# ---------- Data ----------
USER_ID = user_email.strip().lower()
TODAY = "(now() AT TIME ZONE 'Asia/Dhaka')::date"


def query(sql, params):
    with db() as c:
        return c.cursor(row_factory=dict_row).execute(sql, params).fetchall()


def run(sql, params):
    with db() as c:
        c.execute(sql, params)


def get_campaigns():
    return query(f"""
        SELECT p.*, t.notes,
               p.campaign_no = MAX(p.campaign_no) OVER (PARTITION BY p.topic_id) AS latest,
               d.started, d.finished,
               COALESCE(d.finished < {TODAY}, FALSE) AS can_restart
        FROM campaign_progress p
        JOIN topics t ON t.id = p.topic_id
        LEFT JOIN (SELECT campaign_id, MIN(done_on) AS started, MAX(done_on) AS finished
                   FROM campaign_days GROUP BY campaign_id) d USING (campaign_id)
        WHERE p.user_id = %s
        ORDER BY p.name, p.campaign_no""", (USER_ID,))


def mark_done(campaign_id):
    run("""INSERT INTO campaign_days (campaign_id, day_no)
           SELECT c.id, COUNT(d.day_no) + 1
           FROM campaigns c
           JOIN topics t ON t.id = c.topic_id AND t.user_id = %s
           LEFT JOIN campaign_days d ON d.campaign_id = c.id
           WHERE c.id = %s
           GROUP BY c.id
           HAVING COUNT(d.day_no) < 5
           ON CONFLICT DO NOTHING""", (USER_ID, campaign_id))


def restart(campaign_id):
    run("""INSERT INTO campaigns (topic_id, campaign_no)
           SELECT c.topic_id, c.campaign_no + 1
           FROM campaigns c JOIN topics t ON t.id = c.topic_id
           WHERE c.id = %s AND t.user_id = %s
           ON CONFLICT DO NOTHING""", (campaign_id, USER_ID))


def undo_today(campaign_id):
    run(f"""DELETE FROM campaign_days d USING campaigns c, topics t
            WHERE d.campaign_id = c.id AND c.topic_id = t.id
              AND t.user_id = %s AND c.id = %s AND d.done_on = {TODAY}""",
        (USER_ID, campaign_id))


def subject_names():
    """Existing subjects, ignoring differences in capital letters."""
    names = {}
    for r in query("SELECT subject FROM topics WHERE user_id = %s AND subject IS NOT NULL ORDER BY id",
                   (USER_ID,)):
        names.setdefault(r["subject"].strip().casefold(), r["subject"].strip())
    return sorted(names.values(), key=str.casefold)


def subject_box(label, current=None):
    options = subject_names()
    match = {o.casefold(): o for o in options}
    index = options.index(match[current.strip().casefold()]) if current else None
    value = st.selectbox(label, options, index=index, accept_new_options=True,
                         placeholder="Choose or type a new one")
    value = (value or "").strip()
    return match.get(value.casefold(), value)


def add_topic(name, subject, notes):
    run("""WITH new_topic AS (
               INSERT INTO topics (user_id, name, subject, notes)
               VALUES (%s, %s, %s, %s) RETURNING id)
           INSERT INTO campaigns (topic_id) SELECT id FROM new_topic""",
        (USER_ID, name, subject or None, notes or None))


def delete_topic(topic_id):
    run("DELETE FROM topics WHERE id = %s AND user_id = %s", (topic_id, USER_ID))


def update_topic(topic_id, name, subject, notes):
    run("""UPDATE topics SET name = %s, subject = %s, notes = %s
           WHERE id = %s AND user_id = %s""",
        (name, subject or None, notes or None, topic_id, USER_ID))


def edit_form(r, place):
    with st.form(f"edit_{place}_{r['topic_id']}"):
        name = st.text_input("Topic name", r["name"])
        subject = subject_box("Subject", r["subject"])
        notes = st.text_area("List to memorise", r["notes"] or "", height=200)
        if st.form_submit_button("Save changes", use_container_width=True):
            if not name.strip():
                st.error("Enter a topic name.")
            else:
                try:
                    update_topic(r["topic_id"], name.strip(), subject, notes.strip())
                    st.rerun()
                except psycopg.errors.UniqueViolation:
                    st.error("You already have a topic with this name.")


# ---------- Screens ----------
with st.sidebar:
    st.write(f"Signed in as **{user_name}**")
    if st.button("Log out"):
        logout()

st.title("Memorisation Tracker")
rows = get_campaigns()
# Ongoing topics, plus ones finished today so the last tick stays visible
today = [r for r in rows if r["latest"] and (r["days_done"] < 5 or r["done_today"])]
completed = [r for r in rows if r["days_done"] == 5]

tab_today, tab_add, tab_done = st.tabs(["Today", "Add topic", "Completed"])

with tab_today:
    shown = today
    subjects = subject_names()
    if subjects:
        pick = st.selectbox("Filter by subject", ["All subjects"] + subjects)
        if pick != "All subjects":
            shown = [r for r in today if (r["subject"] or "").strip().casefold() == pick.casefold()]
    if not today:
        st.info("No ongoing topics. Add one in the Add topic tab.")
    elif not shown:
        st.info("No ongoing topics in this subject.")
    else:
        st.subheader(f"{sum(r['done_today'] for r in shown)} of {len(shown)} done today")
    for r in sorted(shown, key=lambda r: r["done_today"]):
        with st.container(border=True):
            st.markdown(f"**{r['name']}**")
            dots = "●" * r["days_done"] + "○" * r["days_left"]
            st.markdown(f'<span class="dots">{dots}</span>', unsafe_allow_html=True)
            info = f"{r['days_done']} days done, {r['days_left']} left"
            st.caption(f"{r['subject']}: {info}" if r["subject"] else info)
            if r["done_today"]:
                st.button("Undo today's mark", key=f"undo_{r['campaign_id']}",
                          on_click=undo_today, args=(r["campaign_id"],),
                          use_container_width=True)
            else:
                st.button("I recited it 100 times", key=f"done_{r['campaign_id']}",
                          type="primary", use_container_width=True,
                          on_click=mark_done, args=(r["campaign_id"],))
            with st.expander("Show list / options"):
                st.text(r["notes"] or "No list saved.")
                if st.toggle("Edit topic", key=f"t_today_{r['topic_id']}"):
                    edit_form(r, "today")
                if st.checkbox("I want to delete this topic and its history", key=f"c_{r['topic_id']}"):
                    st.button("Delete topic", key=f"del_{r['topic_id']}",
                              on_click=delete_topic, args=(r["topic_id"],))

with tab_add:
    with st.form("new_topic", clear_on_submit=True):
        name = st.text_input("Topic name")
        subject = subject_box("Subject (optional)")
        notes = st.text_area("List to memorise (optional)", height=200)
        if st.form_submit_button("Add topic", use_container_width=True):
            if not name.strip():
                st.error("Enter a topic name.")
            else:
                try:
                    add_topic(name.strip(), subject, notes.strip())
                    st.rerun()
                except psycopg.errors.UniqueViolation:
                    st.error("You already have a topic with this name.")

with tab_done:
    a, b = st.columns(2)
    a.metric("Campaigns completed", len(completed))
    b.metric("Topics completed", len({r["topic_id"] for r in completed}))
    for r in sorted(completed, key=lambda r: r["finished"], reverse=True):
        with st.container(border=True):
            st.markdown(f"**{r['name']}** (round {r['campaign_no']})")
            st.caption(f"{r['started']:%d %b %Y} to {r['finished']:%d %b %Y}")
            if r["latest"]:
                if st.toggle("Edit topic", key=f"t_done_{r['topic_id']}"):
                    edit_form(r, "done")
                st.button(
                    "Restart campaign", key=f"re_{r['campaign_id']}",
                    disabled=not r["can_restart"],
                    help=None if r["can_restart"] else "Available from tomorrow",
                    on_click=restart, args=(r["campaign_id"],),
                )