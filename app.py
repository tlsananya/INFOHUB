
from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
from pathlib import Path

app = Flask(__name__)
app.secret_key = "change-this-to-a-random-secret-key"

DATABASE = Path(__file__).with_name("infohub.db")

ROLES = ["Admin", "Major Lead", "Minor Lead", "Member", "Community"]


# DATABASE CONNECTION
def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


# DATABASE INITIALIZATION
def initialize_database():
    with get_db() as db:

        # Create the InfoBits table if it does not already exist.
        db.execute("""
            CREATE TABLE IF NOT EXISTS infobits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                submitted_by TEXT NOT NULL,
                status TEXT DEFAULT 'Pending',
                role TEXT NOT NULL DEFAULT 'Major Lead'
            )
        """)

        # Check whether the role column exists in an older database.
        columns = [
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(infobits)"
            ).fetchall()
        ]

        # Add the column only if it is missing.
        if "role" not in columns:
            db.execute("""
                ALTER TABLE infobits
                ADD COLUMN role TEXT NOT NULL DEFAULT 'Major Lead'
            """)


initialize_database()


# CHECK THE CURRENT USER'S ROLE
def current_role():
    return session.get("role")


def require_role(*allowed_roles):
    return current_role() in allowed_roles


# HOME PAGE
@app.route("/")
def home():
    return render_template("index.html")


# LOGIN PAGE
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":

        selected_role = request.form.get("role", "").strip()

        if selected_role not in ROLES:
            return "Invalid user category.", 400

        session["role"] = selected_role

        destinations = {
            "Admin": "admin",
            "Major Lead": "major_lead",
            "Minor Lead": "minor_lead",
            "Member": "member",
            "Community": "community"
        }

        return redirect(url_for(destinations[selected_role]))

    return render_template("login.html")


# LOGOUT
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


# ADMIN DASHBOARD
@app.route("/admin")
def admin():

    if not require_role("Admin"):
        return redirect(url_for("login"))

    with get_db() as db:
        infobits = db.execute(
            "SELECT * FROM infobits ORDER BY id DESC"
        ).fetchall()

    return render_template("admin.html", infobits=infobits)


# MAJOR LEAD DASHBOARD
@app.route("/major-lead")
def major_lead():

    if not require_role("Major Lead"):
        return redirect(url_for("login"))

    with get_db() as db:
        infobits = db.execute(
            "SELECT * FROM infobits WHERE role = ? ORDER BY id DESC",
            ("Major Lead",)
        ).fetchall()

    return render_template("major_lead.html", infobits=infobits)


# MINOR LEAD DASHBOARD
@app.route("/minor-lead")
def minor_lead():

    if not require_role("Minor Lead"):
        return redirect(url_for("login"))

    with get_db() as db:
        infobits = db.execute(
            "SELECT * FROM infobits WHERE role = ? ORDER BY id DESC",
            ("Minor Lead",)
        ).fetchall()

    return render_template("minor_lead.html", infobits=infobits)


# MEMBER DASHBOARD
@app.route("/member")
def member():

    if not require_role("Member"):
        return redirect(url_for("login"))

    return render_template("member.html")


# COMMUNITY DASHBOARD
@app.route("/community")
def community():

    if not require_role("Community"):
        return redirect(url_for("login"))

    with get_db() as db:
        infobits = db.execute(
            "SELECT * FROM infobits WHERE status = 'Approved' "
            "ORDER BY id DESC"
        ).fetchall()

    return render_template("community.html", infobits=infobits)


# SUBMIT AN INFOBIT
@app.route("/submit", methods=["POST"])
def submit():

    role = current_role()

    # Only Major Leads and Minor Leads can submit InfoBits.
    if role not in ["Major Lead", "Minor Lead"]:
        return "You are not authorised to submit InfoBits.", 403

    title = request.form.get("title", "").strip()
    category = request.form.get("category", "").strip()
    description = request.form.get("description", "").strip()
    submitted_by = request.form.get("submitted_by", "").strip()

    allowed_categories = [
        "Event", "Announcement", "Registration", "Deadline"
    ]

    if not all([title, category, description, submitted_by]):
        return "Please complete all fields.", 400

    if category not in allowed_categories:
        return "Invalid InfoBit category.", 400

    with get_db() as db:
        db.execute("""
            INSERT INTO infobits
            (title, category, description, submitted_by, role)
            VALUES (?, ?, ?, ?, ?)
        """, (title, category, description, submitted_by, role))

    if role == "Major Lead":
        return redirect(url_for("major_lead"))

    return redirect(url_for("minor_lead"))


# ADMIN REVIEWS AN INFOBIT
@app.route("/review/<int:bit_id>/<action>", methods=["POST"])
def review(bit_id, action):

    if not require_role("Admin"):
        return "You are not authorised to review InfoBits.", 403

    if action not in ["Approved", "Rejected"]:
        return "Invalid action.", 400

    with get_db() as db:
        db.execute(
            "UPDATE infobits SET status = ? WHERE id = ?",
            (action, bit_id)
        )

    return redirect(url_for("admin"))


# RUN APPLICATION
if __name__ == "__main__":
    app.run(debug=True)
