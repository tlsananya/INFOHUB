import os
import re
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash
)
from werkzeug.security import (
    generate_password_hash, check_password_hash
)
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)

# Secure application secret
secret_key = os.environ.get("INFOHUB_SECRET_KEY")
if not secret_key:
    raise RuntimeError(
        "INFOHUB_SECRET_KEY is missing. Set it before starting INFOHUB."
    )

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(os.environ.get("INFOHUB_HTTPS") == "1"),
)

csrf = CSRFProtect(app)

from flask_wtf.csrf import generate_csrf
app.jinja_env.globals["csrf_token"] = generate_csrf

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError(
        "DATABASE_URL is missing. Set your Supabase PostgreSQL connection string."
    )


class Database:
    """Adapter for existing parameterized SQL queries."""

    def __init__(self, connection):
        self.connection = connection

    def execute(self, query, parameters=None):
        query = query.replace("?", "%s")
        return self.connection.execute(query, parameters or ())


@contextmanager
def get_db():
    connection = psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row,
        sslmode="require"
    )
    try:
        yield Database(connection)
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


# DATABASE INITIALIZATION
def initialize_database():
    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS infobits (
                id BIGSERIAL PRIMARY KEY,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                submitted_by TEXT NOT NULL,
                status TEXT DEFAULT 'Pending',
                role TEXT DEFAULT 'Member',
                organization TEXT DEFAULT '',
                reviewer_role TEXT DEFAULT '',
                additional_info TEXT DEFAULT ''
            )
        """)

        db.execute("""
            ALTER TABLE infobits
            ADD COLUMN IF NOT EXISTS role TEXT DEFAULT 'Member'
        """)

        db.execute("""
            ALTER TABLE infobits
            ADD COLUMN IF NOT EXISTS organization TEXT DEFAULT ''
        """)

        db.execute("""
            ALTER TABLE infobits
            ADD COLUMN IF NOT EXISTS reviewer_role TEXT DEFAULT ''
        """)

        db.execute("""
            ALTER TABLE infobits
            ADD COLUMN IF NOT EXISTS additional_info TEXT DEFAULT ''
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS reviewer_assignments (
                id BIGSERIAL PRIMARY KEY,
                organization TEXT NOT NULL UNIQUE,
                reviewer_role TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id BIGSERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'Community',
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                approval_status TEXT NOT NULL DEFAULT 'Approved',
                approved_at TIMESTAMPTZ,
                rejection_reason TEXT DEFAULT ''
            )
        """)

        db.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS approval_status
            TEXT NOT NULL DEFAULT 'Approved'
        """)

        db.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ
        """)

        db.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS rejection_reason TEXT DEFAULT ''
        """)


initialize_database()


ADMIN_EMAILS = {
    "aamna.tahseen_2030@woxsen.edu.in",
    "fatima.zahrakhan_2030@woxsen.edu.in",
    "vanshika.v_2030@woxsen.edu.in",
    "ananya.t_2030@woxsen.edu.in"
}

ROLES = [
    "Admin", "Major Lead", "Minor Lead", "Member", "Community"
]

ASSIGNABLE_ROLES = [
    "Major Lead", "Minor Lead", "Member", "Community"
]

CATEGORIES = [
    "Event", "Announcement", "Registration", "Deadline"
]


# SESSION AND ROLE CHECKS
def current_role():
    user_id = session.get("user_id")

    if not user_id:
        return None

    with get_db() as db:
        user = db.execute("""
            SELECT role, approval_status, email
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    if (
        user is None
        or user["approval_status"] != "Approved"
        or user["role"] not in ROLES
        or (
            user["role"] == "Admin"
            and user["email"].strip().lower() not in ADMIN_EMAILS
        )
    ):
        session.clear()
        return None

    session["role"] = user["role"]
    return user["role"]


def require_role(*roles):
    return current_role() in roles


def is_protected_admin(email):
    return email.strip().lower() in ADMIN_EMAILS


def is_authorized_admin(user):
    return (
        user is not None
        and user["email"].strip().lower() in ADMIN_EMAILS
        and user["role"] == "Admin"
        and user["approval_status"] == "Approved"
    )


def redirect_to_dashboard(role):
    destinations = {
        "Admin": "admin",
        "Major Lead": "major_lead",
        "Minor Lead": "minor_lead",
        "Member": "member",
        "Community": "community"
    }

    endpoint = destinations.get(role)

    if endpoint is None:
        session.clear()
        return redirect(url_for("login"))

    return redirect(url_for(endpoint))


# HOME PAGE
@app.route("/")
def home():
    return render_template("index.html")


# REGISTRATION
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([name, email, password, confirm_password]):
            flash("Please complete all registration fields.", "error")
            return redirect(url_for("register"))

        if not re.fullmatch(r"[^@\s]+@woxsen\.edu\.in", email):
            flash(
                "Please use a valid Woxsen University email address.",
                "error"
            )
            return redirect(url_for("register"))

        if len(password) < 8:
            flash(
                "Your password must contain at least 8 characters.",
                "error"
            )
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Your passwords do not match.", "error")
            return redirect(url_for("register"))

        try:
            with get_db() as db:
                db.execute("""
                    INSERT INTO users
                    (name, email, password_hash, role, approval_status)
                    VALUES (?, ?, ?, 'Pending', 'Pending')
                """, (
                    name,
                    email,
                    generate_password_hash(password)
                ))

        except psycopg.IntegrityError:
            flash(
                "An account with this email already exists. "
                "Please sign in instead.",
                "error"
            )
            return redirect(url_for("register"))

        flash(
            "Registration successful! Your account has been submitted "
            "for Admin approval. You can sign in once your account "
            "has been approved and assigned a role.",
            "success"
        )
        return redirect(url_for("register"))

    return render_template("register.html")


# LOGIN
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter your email and password.", "error")
            return render_template("login.html"), 400

        with get_db() as db:
            user = db.execute("""
                SELECT * FROM users WHERE email = ?
            """, (email,)).fetchone()

        if user is None or not check_password_hash(
            user["password_hash"], password
        ):
            flash("Incorrect email or password. Please try again.", "error")
            return render_template("login.html"), 401

        if user["approval_status"] == "Pending":
            flash(
                "Your account is awaiting Admin approval. "
                "You can sign in once your account has been approved "
                "and assigned a role.",
                "error"
            )
            return render_template("login.html"), 403

        if user["approval_status"] == "Rejected":
            flash(
                "Your account registration was not approved. "
                "Please contact INFOHUB administration.",
                "error"
            )
            return render_template("login.html"), 403

        if user["role"] not in ROLES or user["role"] == "Pending":
            flash(
                "Your account has not been assigned a valid role. "
                "Please contact INFOHUB administration.",
                "error"
            )
            return render_template("login.html"), 403

        if (
            user["role"] == "Admin"
            and user["email"].strip().lower() not in ADMIN_EMAILS
        ):
            flash(
                "This account is not authorised for Admin access.",
                "error"
            )
            return render_template("login.html"), 403

        session.clear()
        session["user_id"] = user["id"]
        session["name"] = user["name"]
        session["email"] = user["email"]
        session["role"] = user["role"]

        return redirect_to_dashboard(user["role"])

    return render_template("login.html")


# LOGOUT
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))
# ADMIN DASHBOARD AND REVIEWER ASSIGNMENTS
@app.route("/admin", methods=["GET", "POST"])
def admin():

    if not require_role("Admin"):
        return redirect(url_for("login"))

    if request.method == "POST":

        organization = request.form.get("organization", "").strip()
        reviewer_role = request.form.get("reviewer_role", "").strip()

        if not organization:
            return "Enter a club or department name.", 400

        if reviewer_role not in ["Major Lead", "Minor Lead"]:
            return "Invalid reviewer category.", 400

        with get_db() as db:
            db.execute("""
                INSERT INTO reviewer_assignments
                (organization, reviewer_role)
                VALUES (?, ?)
                ON CONFLICT(organization)
                DO UPDATE SET reviewer_role = excluded.reviewer_role
            """, (organization, reviewer_role))

        return redirect(url_for("admin"))

    with get_db() as db:

        assignments = db.execute("""
            SELECT * FROM reviewer_assignments
            ORDER BY organization
        """).fetchall()

        users = db.execute("""
            SELECT id, name, email, role, approval_status, created_at
            FROM users
            WHERE approval_status = 'Approved'
            ORDER BY name
        """).fetchall()

        pending_users = db.execute("""
            SELECT id, name, email, role, created_at
            FROM users
            WHERE approval_status = 'Pending'
            ORDER BY created_at ASC
        """).fetchall()

    return render_template(
        "admin.html",
        assignments=assignments,
        users=users,
        pending_users=pending_users
    )


# ADMIN: APPROVE A NEW ACCOUNT AND ASSIGN ROLE
@app.route("/admin/approve-user/<int:user_id>", methods=["POST"])
def approve_user(user_id):

    if not require_role("Admin"):
        return "Not authorised.", 403

    new_role = request.form.get("role", "").strip()

    if new_role not in ASSIGNABLE_ROLES:
        return "Invalid role selection.", 400

    with get_db() as db:

        user = db.execute("""
            SELECT id, email, approval_status
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if user is None:
            return "User not found.", 404

        if user["approval_status"] != "Pending":
            return "This account is no longer awaiting approval.", 400

        if is_protected_admin(user["email"]):
            return (
                "This is a protected Admin email. "
                "Use the initial Admin setup process."
            ), 403

        db.execute("""
            UPDATE users
            SET role = ?,
                approval_status = 'Approved',
                approved_at = CURRENT_TIMESTAMP,
                rejection_reason = ''
            WHERE id = ?
        """, (new_role, user_id))

    return redirect(url_for("admin"))


# ADMIN: REJECT A NEW ACCOUNT
@app.route("/admin/reject-user/<int:user_id>", methods=["POST"])
def reject_user(user_id):

    if not require_role("Admin"):
        return "Not authorised.", 403

    reason = request.form.get("reason", "").strip()

    with get_db() as db:

        user = db.execute("""
            SELECT id, email, approval_status
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if user is None:
            return "User not found.", 404

        if user["approval_status"] != "Pending":
            return "This account is no longer awaiting approval.", 400

        if is_protected_admin(user["email"]):
            return "Protected Admin accounts cannot be rejected here.", 403

        db.execute("""
            UPDATE users
            SET approval_status = 'Rejected',
                role = 'Pending',
                rejection_reason = ?
            WHERE id = ?
        """, (reason, user_id))

    return redirect(url_for("admin"))


# ADMIN: UPDATE AN APPROVED USER'S ROLE
@app.route("/admin/update-role/<int:user_id>", methods=["POST"])
def update_user_role(user_id):

    if not require_role("Admin"):
        return "Not authorised.", 403

    new_role = request.form.get("role", "").strip()

    if new_role not in ASSIGNABLE_ROLES:
        return "Invalid role selection.", 400

    with get_db() as db:

        user = db.execute("""
            SELECT id, email, role, approval_status
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if user is None:
            return "User not found.", 404

        if is_protected_admin(user["email"]):
            return "Authorised Admin accounts are protected.", 403

        if user["approval_status"] != "Approved":
            return "Only approved accounts can have their role changed.", 400

        db.execute("""
            UPDATE users
            SET role = ?
            WHERE id = ?
        """, (new_role, user_id))

    return redirect(url_for("admin"))


# MAJOR LEAD DASHBOARD
@app.route("/major-lead")
def major_lead():

    if not require_role("Major Lead"):
        return redirect(url_for("login"))

    with get_db() as db:
        infobits = db.execute("""
            SELECT * FROM infobits
            WHERE reviewer_role = 'Major Lead'
            ORDER BY id DESC
        """).fetchall()

    return render_template("major_lead.html", infobits=infobits)


# MAJOR LEAD: CREATE ACADEMIC INFOBIT
@app.route("/major-submit", methods=["POST"])
def major_submit():

    if not require_role("Major Lead"):
        return "Not authorised.", 403

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "").strip()
    description = request.form.get("description", "").strip()
    submitted_by = session.get("name", "")

    if not all([title, category, description, submitted_by]):
        return "Please complete all fields.", 400

    if category not in CATEGORIES:
        return "Invalid category.", 400

    with get_db() as db:
        db.execute("""
            INSERT INTO infobits
            (title, category, description, submitted_by,
             status, role, organization, reviewer_role)
            VALUES (?, ?, ?, ?, 'Pending',
                    'Major Lead', 'Academic', 'Major Lead')
        """, (title, category, description, submitted_by))

    return redirect(url_for("major_lead"))


# MINOR LEAD DASHBOARD
@app.route("/minor-lead")
def minor_lead():

    if not require_role("Minor Lead"):
        return redirect(url_for("login"))

    with get_db() as db:
        infobits = db.execute("""
            SELECT * FROM infobits
            WHERE reviewer_role = 'Minor Lead'
            ORDER BY id DESC
        """).fetchall()

    return render_template("minor_lead.html", infobits=infobits)


# MINOR LEAD: PUBLISH INFOBIT
@app.route("/minor-submit", methods=["POST"])
def minor_submit():

    if not require_role("Minor Lead"):
        return "Not authorised.", 403

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "").strip()
    description = request.form.get("description", "").strip()
    submitted_by = session.get("name", "")
    organization = request.form.get("organization", "").strip()

    if not all([title, category, description, submitted_by, organization]):
        return "Please complete all fields.", 400

    if category not in CATEGORIES:
        return "Invalid category.", 400

    with get_db() as db:
        db.execute("""
            INSERT INTO infobits
            (title, category, description, submitted_by,
             status, role, organization, reviewer_role)
            VALUES (?, ?, ?, ?, 'Published',
                    'Minor Lead', ?, 'Minor Lead')
        """, (title, category, description, submitted_by, organization))

    return redirect(url_for("minor_lead"))
# MEMBER DASHBOARD
@app.route("/member")
def member():

    if not require_role("Member"):
        return redirect(url_for("login"))

    member_name = session.get("name", "")

    with get_db() as db:

        organizations = db.execute("""
            SELECT organization
            FROM reviewer_assignments
            WHERE reviewer_role = 'Minor Lead'
            ORDER BY organization
        """).fetchall()

        my_infobits = db.execute("""
            SELECT * FROM infobits
            WHERE submitted_by = ?
            AND role = 'Member'
            ORDER BY id DESC
        """, (member_name,)).fetchall()

    return render_template(
        "member.html",
        organizations=organizations,
        infobits=my_infobits
    )


# MEMBER: SUBMIT INFOBIT
@app.route("/submit", methods=["POST"])
def submit():

    if not require_role("Member"):
        return "Only Members can submit InfoBits.", 403

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "").strip()
    description = request.form.get("description", "").strip()
    submitted_by = session.get("name", "")
    organization = request.form.get("organization", "").strip()

    if not all([title, category, description, submitted_by, organization]):
        return "Please complete all fields.", 400

    if category not in CATEGORIES:
        return "Invalid category.", 400

    with get_db() as db:

        assignment = db.execute("""
            SELECT reviewer_role
            FROM reviewer_assignments
            WHERE organization = ?
        """, (organization,)).fetchone()

        if assignment is None or assignment["reviewer_role"] != "Minor Lead":
            return "No Minor Lead has been assigned to this club or department.", 400

        db.execute("""
            INSERT INTO infobits
            (title, category, description, submitted_by,
             status, role, organization, reviewer_role)
            VALUES (?, ?, ?, ?, 'Pending',
                    'Member', ?, 'Minor Lead')
        """, (
            title,
            category,
            description,
            submitted_by,
            organization
        ))

    return redirect(url_for("member"))


# LEAD REVIEW
@app.route("/review/<int:bit_id>/<action>", methods=["POST"])
def review(bit_id, action):

    role = current_role()

    if role not in ["Major Lead", "Minor Lead"]:
        return "Only Leads can review InfoBits.", 403

    if action not in ["Approved", "Rejected"]:
        return "Invalid review action.", 400

    additional_info = request.form.get("additional_info", "").strip()

    with get_db() as db:

        bit = db.execute("""
            SELECT * FROM infobits WHERE id = ?
        """, (bit_id,)).fetchone()

        if bit is None:
            return "InfoBit not found.", 404

        if bit["reviewer_role"] != role:
            return "This InfoBit is not assigned to your Lead category.", 403

        if bit["status"] != "Pending":
            return "This InfoBit has already been reviewed.", 400

        if role == "Major Lead" and bit["role"] != "Major Lead":
            return "Invalid academic submission.", 403

        if role == "Minor Lead" and bit["role"] != "Member":
            return "Minor Leads can review Member submissions only.", 403

        db.execute("""
            UPDATE infobits
            SET status = ?, additional_info = ?
            WHERE id = ?
        """, (action, additional_info, bit_id))

    if role == "Major Lead":
        return redirect(url_for("major_lead"))

    return redirect(url_for("minor_lead"))


# PUBLIC COMMUNITY
@app.route("/community")
def community():

    with get_db() as db:
        infobits = db.execute("""
            SELECT * FROM infobits
            WHERE status IN ('Approved', 'Published')
            ORDER BY id DESC
        """).fetchall()

    return render_template("community.html", infobits=infobits)


if __name__ == "__main__":
    app.run(debug=False)