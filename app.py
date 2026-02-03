"""
2FA Demo Web Application
This Flask application demonstrates a simple two‑factor authentication (2FA)
implementation using time‑based one‑time passwords (TOTP).  Users can
register with a username and password; a unique TOTP secret is generated
during registration.  During login they must provide both their password
and a valid TOTP code from an authenticator app (e.g. Google Authenticator).

For educational purposes only – this code is simplified to focus on
core concepts.  Production systems should enforce HTTPS, implement rate
limiting, encrypt TOTP secrets at rest, and use secure session
management.  See the accompanying report for improvement suggestions.
"""

import os
import sqlite3
from datetime import datetime

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_file
)
from werkzeug.security import generate_password_hash, check_password_hash
import pyotp
import qrcode
from io import BytesIO


def init_db(app: Flask) -> None:
    """Initialize the SQLite database if it does not already exist."""
    db_path = os.path.join(app.instance_path, "users.db")
    os.makedirs(app.instance_path, exist_ok=True)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            totp_secret TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()


def create_app() -> Flask:
    """Application factory to create and configure the Flask app."""
    app = Flask(__name__)
    # The secret key is used to secure sessions. In a real system this should
    # be generated randomly and stored securely (e.g. via an environment variable).
    app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "devsecret")
    # Ensure the instance folder exists for the SQLite database
    os.makedirs(app.instance_path, exist_ok=True)
    # Initialize the database
    init_db(app)

    def get_db_connection():
        db_path = os.path.join(app.instance_path, "users.db")
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        return conn

    @app.route("/")
    def index():
        """Home page redirects to the dashboard if logged in, otherwise to login."""
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        """Handle user registration by creating a hashed password and TOTP secret."""
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            if not username or not password:
                flash("יש למלא שם משתמש וסיסמה.")
                return render_template("register.html")
            # Generate password hash
            pw_hash = generate_password_hash(password)
            # Create a random base32 secret for the TOTP
            totp_secret = pyotp.random_base32()
            try:
                conn = get_db_connection()
                cur = conn.cursor()
                cur.execute(
                    "INSERT INTO users (username, password_hash, totp_secret) VALUES (?, ?, ?)",
                    (username, pw_hash, totp_secret),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                flash("שם המשתמש כבר קיים. נא לבחור שם אחר.")
                return render_template("register.html")
            finally:
                conn.close()
            # Generate otpauth URI for authenticator apps
            # The issuer label (e.g. "2FA Demo") appears in the authenticator app
            issuer = "2FA Demo"
            otp = pyotp.TOTP(totp_secret)
            otpauth_uri = otp.provisioning_uri(name=username, issuer_name=issuer)
            # Store the otpauth_uri in the session temporarily for display
            session["otpauth_uri"] = otpauth_uri
            session["new_username"] = username
            flash("נרשמת בהצלחה! אנא סרוק/י את קוד ה‑QR באפליקציית המאמת שלך.")
            return redirect(url_for("qr_code"))
        return render_template("register.html")

    @app.route("/qr-code")
    def qr_code():
        """Display the QR code for the newly registered user."""
        otpauth_uri = session.get("otpauth_uri")
        username = session.get("new_username")
        if not otpauth_uri or not username:
            flash("אין נתוני רישום להצגת קוד QR.")
            return redirect(url_for("register"))
        return render_template("qrcode.html", otpauth_uri=otpauth_uri, username=username)

    @app.route("/qrcode_image")
    def qrcode_image():
        """Serve the generated QR code image for the otpauth URI."""
        otpauth_uri = session.get("otpauth_uri")
        if not otpauth_uri:
            # Return 404 if no URI available
            return "", 404
        # Generate QR code using qrcode library
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L)
        qr.add_data(otpauth_uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        # Save image to a bytes buffer
        buf = BytesIO()
        img.save(buf, format="PNG")
        buf.seek(0)
        return send_file(buf, mimetype="image/png")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        """First step of login: verify username and password."""
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
            user = cur.fetchone()
            conn.close()
            if user and check_password_hash(user["password_hash"], password):
                # Password is valid; store temporary user id for 2FA verification
                session["pre_2fa_user"] = user["id"]
                # Redirect to TOTP verification
                return redirect(url_for("verify_2fa"))
            else:
                flash("שם משתמש או סיסמה שגויים.")
        return render_template("login.html")

        
    @app.route("/verify", methods=["GET", "POST"])
    def verify_2fa():
        """Second step of login: verify TOTP code."""
        user_id = session.get("pre_2fa_user")
        if not user_id:
            flash("אין נתוני התחברות. נא להתחבר מחדש.")
            return redirect(url_for("login"))
        if request.method == "POST":
            token = request.form.get("token", "").strip()
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute("SELECT totp_secret FROM users WHERE id = ?", (user_id,))
            row = cur.fetchone()
            conn.close()
            if row:
                totp_secret = row["totp_secret"]
                totp = pyotp.TOTP(totp_secret)
                # allow one time step before and after to accommodate slight time drift
                verified = totp.verify(token, valid_window=1)
                if verified:
                    # Authentication successful; mark user as logged in
                    session.pop("pre_2fa_user")
                    session["user_id"] = user_id
                    flash("התחברת בהצלחה!")
                    return redirect(url_for("dashboard"))
            flash("קוד אימות שגוי. אנא נסה שנית.")
        return render_template("verify.html")

    @app.route("/dashboard")
    def dashboard():
        """Simple dashboard page for authenticated users."""
        user_id = session.get("user_id")
        if not user_id:
            flash("עליך להתחבר כדי לגשת לדף זה.")
            return redirect(url_for("login"))
        # Retrieve username to greet the user
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT username FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
        conn.close()
        username = row["username"] if row else "משתמש"
        return render_template("dashboard.html", username=username)

    @app.route("/logout")
    def logout():
        """Log out the current user by clearing the session."""
        session.clear()
        flash("התנתקת מהמערכת.")
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":
    app = create_app()
    # Run development server. In production, use a WSGI server like gunicorn.
    app.run(debug=True)