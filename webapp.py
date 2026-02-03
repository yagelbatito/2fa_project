#!/usr/bin/env python3
"""
Minimal web application implementing a two‑factor authentication (2FA) system
using only Python's standard library.  This server provides registration,
login, TOTP verification, and a simple dashboard for authenticated users.

Because external libraries cannot be installed in this environment, the
TOTP algorithm and password hashing are implemented manually.  The server
uses an in‑memory session store and persists user data in a JSON file.

To run the server, execute:

    python3 webapp.py

Then visit http://localhost:8000/register in your browser.

Notes:
  * This demonstration is for educational purposes and lacks many security
    features required in production (e.g., HTTPS, CSRF protection,
    rate limiting, proper session storage, encryption of secrets).
  * Improvement suggestions are discussed in the accompanying report.
"""
import base64
import hmac
import hashlib
import json
import os
import secrets
import struct
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

DATA_FILE = os.path.join(os.path.dirname(__file__), "users.json")
SESSION_COOKIE_NAME = "session_id"


def load_users() -> dict:
    """Load users from the JSON data file. Return an empty dict if file missing."""
    if not os.path.exists(DATA_FILE):
        return {}
    with open(DATA_FILE, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}


def save_users(users: dict) -> None:
    """Persist users to the JSON data file."""
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f)


def generate_totp_secret(length: int = 10) -> str:
    """Generate a base32‑encoded secret for TOTP (80 bits by default)."""
    return base64.b32encode(os.urandom(length)).decode("utf-8")


def generate_password_hash(password: str, salt: bytes = None) -> tuple:
    """
    Generate a salted password hash using PBKDF2‑HMAC‑SHA256.

    Returns a tuple (salt, hash_hex).  The salt is returned as bytes and
    should be stored alongside the hash for verification.
    """
    if salt is None:
        salt = os.urandom(16)
    pw_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100_000
    )
    return salt, pw_hash.hex()


def verify_password(password: str, salt_hex: str, stored_hash_hex: str) -> bool:
    """Verify a password against the stored salt and hash (both hex strings)."""
    salt = bytes.fromhex(salt_hex)
    pw_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, 100_000
    ).hex()
    # Constant‑time comparison to mitigate timing attacks
    return hmac.compare_digest(pw_hash, stored_hash_hex)


def totp_token(secret: str, interval: int = None, digits: int = 6, period: int = 30) -> str:
    """
    Generate a TOTP token for the given secret at the current time interval.
    Implements RFC 6238 using HMAC‑SHA1.
    """
    if interval is None:
        interval = int(time.time() // period)
    key = base64.b32decode(secret, casefold=True)
    msg = struct.pack(">Q", interval)
    hmac_digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = hmac_digest[-1] & 0x0F
    code_int = struct.unpack(">I", hmac_digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = code_int % (10 ** digits)
    return str(code).zfill(digits)


def verify_totp(token: str, secret: str, valid_window: int = 1, digits: int = 6, period: int = 30) -> bool:
    """
    Verify a user‑provided TOTP token against the current interval and
    adjacent intervals (±valid_window).

    valid_window=1 means that the previous and next intervals are also
    accepted to tolerate slight clock drift.
    """
    try:
        int(token)
    except ValueError:
        return False
    current_interval = int(time.time() // period)
    for delta in range(-valid_window, valid_window + 1):
        if totp_token(secret, current_interval + delta, digits, period) == token:
            return True
    return False


class Simple2FAServer(BaseHTTPRequestHandler):
    """HTTP request handler implementing a simple 2FA system."""

    # In‑memory session store: session_id -> {pre_2fa_user: str, user: str}
    sessions = {}

    def get_cookies(self) -> cookies.SimpleCookie:
        """Parse cookies from the request headers."""
        cookie_header = self.headers.get("Cookie", "")
        return cookies.SimpleCookie(cookie_header)

    def set_cookie(self, key: str, value: str, path: str = "/") -> None:
        """Add a Set‑Cookie header to the response."""
        cookie = cookies.SimpleCookie()
        cookie[key] = value
        cookie[key]["path"] = path
        # HttpOnly mitigates XSS cookie theft; secure not set since no TLS here
        cookie[key]["httponly"] = True
        self.send_header("Set-Cookie", cookie.output(header="").strip())

    def get_session(self) -> dict:
        """Retrieve the session associated with the request or create one."""
        cookie = self.get_cookies().get(SESSION_COOKIE_NAME)
        if cookie and cookie.value in self.sessions:
            return self.sessions[cookie.value]
        # No valid session; create new
        session_id = secrets.token_hex(16)
        self.sessions[session_id] = {}
        # Set cookie for new session
        self.set_cookie(SESSION_COOKIE_NAME, session_id)
        return self.sessions[session_id]

    def do_GET(self):  # noqa: C901 (function too complex)
        """Handle GET requests for various routes."""
        session = self.get_session()
        path = self.path.split("?")[0]
        if path == "/" or path == "":
            # redirect to dashboard or login
            if session.get("user"):
                self.redirect("/dashboard")
            else:
                self.redirect("/login")
            return
        if path == "/register":
            self.respond_html(self.render_register())
            return
        if path == "/login":
            self.respond_html(self.render_login())
            return
        if path == "/verify":
            # ensure pre‑2fa user exists
            if not session.get("pre_2fa_user"):
                self.redirect("/login")
                return
            self.respond_html(self.render_verify())
            return
        if path == "/dashboard":
            if not session.get("user"):
                self.redirect("/login")
                return
            self.respond_html(self.render_dashboard(session["user"]))
            return
        if path == "/logout":
            # Clear session
            session.clear()
            self.redirect("/login")
            return
        if path == "/totp-secret":
            # Only after registration; display secret from session
            if not session.get("new_user_secret") or not session.get("new_user"):
                self.redirect("/register")
                return
            self.respond_html(self.render_totp_secret(session["new_user"], session["new_user_secret"]))
            return
        # 404 for everything else
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"Not Found")

    def do_POST(self):
        """Handle POST requests for registration, login and verification."""
        session = self.get_session()
        path = self.path
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length).decode("utf-8")
        params = parse_qs(body)
        def param(name):
            return params.get(name, [""])[0]
        if path == "/register":
            username = param("username").strip()
            password = param("password")
            if not username or not password:
                self.respond_html(self.render_register(message="יש למלא שם משתמש וסיסמה."))
                return
            users = load_users()
            if username in users:
                self.respond_html(self.render_register(message="שם המשתמש כבר קיים."))
                return
            # Create user
            salt, pw_hash = generate_password_hash(password)
            secret = generate_totp_secret()
            users[username] = {
                "salt": salt.hex(),
                "password_hash": pw_hash,
                "secret": secret,
            }
            save_users(users)
            # Store secret temporarily in session to display to the user
            session["new_user"] = username
            session["new_user_secret"] = secret
            # Redirect to totp secret page
            self.redirect("/totp-secret")
            return
        if path == "/login":
            username = param("username").strip()
            password = param("password")
            users = load_users()
            user = users.get(username)
            if user and verify_password(password, user["salt"], user["password_hash"]):
                # Password correct, store pre‑2fa user
                session["pre_2fa_user"] = username
                self.redirect("/verify")
            else:
                self.respond_html(self.render_login(message="שם משתמש או סיסמה שגויים."))
            return
        if path == "/verify":
            # verify totp
            token = param("token").strip()
            pre_user = session.get("pre_2fa_user")
            if not pre_user:
                self.redirect("/login")
                return
            users = load_users()
            user = users.get(pre_user)
            if user and verify_totp(token, user["secret"], valid_window=1):
                # success
                session.pop("pre_2fa_user", None)
                session["user"] = pre_user
                self.redirect("/dashboard")
            else:
                self.respond_html(self.render_verify(message="קוד אימות שגוי."))
            return
        # Unknown POST path
        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"Not Found")

    # Utility methods for responses
    def respond_html(self, content: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(content.encode("utf-8"))

    def redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    # HTML rendering methods
    def render_template(self, title: str, body: str) -> str:
        """Wrap body content in a simple HTML page."""
        return f"""
<!DOCTYPE html>
<html lang="he" dir="rtl">
  <head>
    <meta charset="UTF-8" />
    <title>{title}</title>
    <style>
      body {{ font-family: sans-serif; background: #f0f0f0; margin: 0; padding: 0; }}
      .container {{ max-width: 600px; margin: 50px auto; padding: 20px; background: #fff; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
      label {{ display: block; margin-top: 1em; }}
      input[type="text"], input[type="password"], input[type="number"] {{ width: 100%; padding: 8px; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }}
      button {{ margin-top: 20px; padding: 10px 20px; background-color: #007BFF; color: #fff; border: none; border-radius: 4px; cursor: pointer; }}
      .message {{ margin-bottom: 1em; padding: 10px; background: #fdecea; color: #a94442; border-radius: 4px; }}
      a {{ color: #007BFF; }}
    </style>
  </head>
  <body>
    <div class="container">
      {body}
    </div>
  </body>
</html>
        """

    def render_register(self, message: str = None) -> str:
        msg_html = f"<div class='message'>{message}</div>" if message else ""
        return self.render_template(
            "רישום משתמש",
            f"""
            <h1>רישום משתמש</h1>
            {msg_html}
            <form method='post' action='/register'>
              <label for='username'>שם משתמש:</label>
              <input type='text' id='username' name='username' required />
              <label for='password'>סיסמה:</label>
              <input type='password' id='password' name='password' required />
              <button type='submit'>צור חשבון</button>
            </form>
            <p>כבר יש לך חשבון? <a href='/login'>התחברות</a></p>
            """
        )

    def render_login(self, message: str = None) -> str:
        msg_html = f"<div class='message'>{message}</div>" if message else ""
        return self.render_template(
            "התחברות",
            f"""
            <h1>התחברות</h1>
            {msg_html}
            <form method='post' action='/login'>
              <label for='username'>שם משתמש:</label>
              <input type='text' id='username' name='username' required />
              <label for='password'>סיסמה:</label>
              <input type='password' id='password' name='password' required />
              <button type='submit'>כניסה</button>
            </form>
            <p>אין לך חשבון? <a href='/register'>הרשמה</a></p>
            """
        )

    def render_verify(self, message: str = None) -> str:
        msg_html = f"<div class='message'>{message}</div>" if message else ""
        return self.render_template(
            "אימות דו‑שלבי",
            f"""
            <h1>אימות דו‑שלבי (TOTP)</h1>
            {msg_html}
            <p>אנא הזן/י את קוד ה‑TOTP מתוך אפליקציית המאמת שלך.</p>
            <form method='post' action='/verify'>
              <label for='token'>קוד אימות:</label>
              <input type='number' id='token' name='token' required />
              <button type='submit'>אימות</button>
            </form>
            """
        )

    def render_dashboard(self, username: str) -> str:
        return self.render_template(
            "לוח בקרה",
            f"""
            <h1>ברוך הבא, {username}!</h1>
            <p>נכנסת למערכת באמצעות אימות דו‑שלבי.</p>
            <p><a href='/logout'>התנתק</a></p>
            """
        )

    def render_totp_secret(self, username: str, secret: str) -> str:
        """Render the page displaying the TOTP secret after registration."""
        # Provide otpauth URI for convenience; some authenticator apps can import
        issuer = "Simple2FA"
        otpauth_uri = (
            f"otpauth://totp/{issuer}:{username}?secret={secret}&issuer={issuer}&digits=6"
        )
        return self.render_template(
            "קוד אימות",
            f"""
            <h1>הגדר/י את המאמת שלך</h1>
            <p>רשמת משתמש חדש בהצלחה!</p>
            <p>כדי להפעיל את האימות, הזן/י את המפתח הבא באפליקציית TOTP שלך (Google&nbsp;Authenticator, Authy ועוד) או השתמש/י בקישור ה‑URI.</p>
            <p><strong>מפתח:</strong> {secret}</p>
            <p><strong>URI:</strong> <code>{otpauth_uri}</code></p>
            <p>לאחר שסיימת לסרוק, באפשרותך <a href='/login'>להתחבר</a>.</p>
            """
        )


def run(server_class=HTTPServer, handler_class=Simple2FAServer, port: int = 8000) -> None:
    """Run the HTTP server on the specified port."""
    server_address = ('', port)
    httpd = server_class(server_address, handler_class)
    print(f"Running 2FA demo server on http://localhost:{port}/ (CTRL+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")


if __name__ == "__main__":
    run()