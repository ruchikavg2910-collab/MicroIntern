from flask import Flask, render_template, request, redirect, session, flash
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from functools import wraps
import os

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "microintern_dev_key")
DATABASE = "microintern.db"


# =========================================================
# DATABASE CONNECTION
# =========================================================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def init_db():

    conn = get_db()

    # USERS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    # STUDENT PROFILES
    conn.execute("""
        CREATE TABLE IF NOT EXISTS student_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            full_name TEXT,
            college TEXT,
            course TEXT,
            year TEXT,
            semester TEXT,
            skills TEXT,
            about TEXT,
            github TEXT,
            linkedin TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # BUSINESS PROFILES
    conn.execute("""
        CREATE TABLE IF NOT EXISTS business_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            company_name TEXT,
            industry TEXT,
            contact_person TEXT,
            contact_email TEXT,
            website TEXT,
            location TEXT,
            description TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # PROJECTS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            business_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            category TEXT,
            description TEXT NOT NULL,
            skills_required TEXT,
            duration TEXT,
            stipend TEXT,
            students_required INTEGER DEFAULT 1,
            deadline TEXT,
            status TEXT DEFAULT 'Open',
            created_at TEXT,
            FOREIGN KEY(business_id) REFERENCES users(id)
        )
    """)

    # APPLICATIONS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            student_id INTEGER NOT NULL,
            cover_letter TEXT,
            status TEXT DEFAULT 'Pending',
            applied_at TEXT,
            UNIQUE(project_id, student_id),
            FOREIGN KEY(project_id) REFERENCES projects(id),
            FOREIGN KEY(student_id) REFERENCES users(id)
        )
    """)

    # SUBMISSIONS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            application_id INTEGER NOT NULL UNIQUE,
            submission_link TEXT,
            technologies TEXT,
            description TEXT,
            notes TEXT,
            score INTEGER,
            feedback TEXT,
            review_status TEXT DEFAULT 'Pending',
            submitted_at TEXT,
            reviewed_at TEXT,
            FOREIGN KEY(application_id) REFERENCES applications(id)
        )
    """)

    # NOTIFICATIONS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            link TEXT,
            is_read INTEGER DEFAULT 0,
            created_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # SKILL RECORDS
    conn.execute("""
        CREATE TABLE IF NOT EXISTS skill_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            skill_name TEXT NOT NULL,
            score INTEGER DEFAULT 0,
            project_id INTEGER,
            created_at TEXT,
            FOREIGN KEY(student_id) REFERENCES users(id)
        )
    """)

    # Safely add extended signup fields to existing profile tables
    def add_columns(table, columns):
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        for column, definition in columns.items():
            if column not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    add_columns("student_profiles", {
        "branch": "TEXT", "graduation_year": "TEXT", "student_id": "TEXT",
        "interests": "TEXT", "experience": "TEXT", "portfolio": "TEXT"
    })
    add_columns("business_profiles", {
        "phone": "TEXT", "company_size": "TEXT", "registration_number": "TEXT",
        "project_details": "TEXT"
    })

    conn.commit()
    conn.close()


# =========================================================
# AUTHENTICATION DECORATORS
# =========================================================

def login_required(f):

    @wraps(f)
    def decorated_function(*args, **kwargs):

        if "user_id" not in session:
            return redirect("/login")

        return f(*args, **kwargs)

    return decorated_function


def role_required(role):

    def decorator(f):

        @wraps(f)
        def decorated_function(*args, **kwargs):

            if "user_id" not in session:
                return redirect("/login")

            if session.get("role") != role:
                return redirect("/dashboard")

            return f(*args, **kwargs)

        return decorated_function

    return decorator

# =========================================================
# NOTIFICATION HELPER
# =========================================================

def create_notification(user_id, message, link=None):

    conn = get_db()

    conn.execute("""
        INSERT INTO notifications
        (user_id, message, link, is_read, created_at)
        VALUES (?, ?, ?, 0, ?)
    """, (
        user_id,
        message,
        link,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


# =========================================================
# HOME
# =========================================================

@app.route("/")
def home():

    return render_template("index.html")


# =========================================================
# SIGNUP
# =========================================================

@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "").strip().lower()

        # Validation
        if not name or not email or not password or not role:
            flash("Please fill all the fields.")
            return redirect("/signup")

        if role not in ["student", "business"]:
            flash("Please select a valid account type.")
            return redirect("/signup")

        if len(password) < 6:
            flash("Password must be at least 6 characters.")
            return redirect("/signup")

        conn = get_db()

        # Check duplicate email
        existing_user = conn.execute(
            "SELECT id FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if existing_user:
            conn.close()
            flash("This email is already registered. Please login.")
            return redirect("/signup")

        # Secure password hashing
        hashed_password = generate_password_hash(password)

        try:

            conn.execute("""
                INSERT INTO users (name, email, password, role)
                VALUES (?, ?, ?, ?)
            """, (
                name,
                email,
                hashed_password,
                role
            ))

            conn.commit()

            # Get newly created user
            user = conn.execute("""
                SELECT * FROM users
                WHERE email = ?
            """, (email,)).fetchone()

            # Automatically login after signup
            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            conn.close()

            flash("Account created successfully!")

            # Direct dashboard redirect
            return redirect("/dashboard")

        except sqlite3.IntegrityError:

            conn.close()
            flash("Email already registered.")
            return redirect("/signup")

    return render_template("signup.html")

# =========================================================
# STUDENT SIGNUP
# =========================================================

@app.route("/student-signup", methods=["GET", "POST"])
def student_signup():
    if request.method == "GET":
        return render_template("student_signup.html")

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    college = request.form.get("college", "").strip()
    course = request.form.get("course", "").strip()
    branch = request.form.get("branch", "").strip()
    year = request.form.get("year", "").strip()
    semester = request.form.get("semester", "").strip()
    graduation_year = request.form.get("graduation_year", "").strip()
    student_id = request.form.get("student_id", "").strip()
    skills = request.form.get("skills", "").strip()
    interests = request.form.get("interests", "").strip()
    experience = request.form.get("experience", "").strip()
    github = request.form.get("github", "").strip()
    linkedin = request.form.get("linkedin", "").strip()
    portfolio = request.form.get("portfolio", "").strip()

    if not all([name, email, phone, password, confirm_password, college, course, year, graduation_year, skills, interests, experience]):
        flash("Please fill all required fields.")
        return redirect("/student-signup")
    if password != confirm_password:
        flash("Passwords do not match.")
        return redirect("/student-signup")
    if len(password) < 8:
        flash("Password must be at least 8 characters.")
        return redirect("/student-signup")

    conn = get_db()
    if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
        conn.close()
        flash("This email is already registered. Please login.")
        return redirect("/student-signup")

    try:
        cursor = conn.execute(
            "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, 'student')",
            (name, email, generate_password_hash(password))
        )
        user_id = cursor.lastrowid
        conn.execute("""
            INSERT INTO student_profiles
            (user_id, full_name, college, course, year, semester, skills, about, github, linkedin, branch, graduation_year, student_id, interests, experience, portfolio)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, name, college, course, year, semester, skills, interests, github, linkedin, branch, graduation_year, student_id, interests, experience, portfolio))
        conn.commit()
        session.clear()
        session["user_id"] = user_id
        session["name"] = name
        session["role"] = "student"
        conn.close()
        flash("Student account created successfully!")
        return redirect("/dashboard")
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("Email already registered.")
        return redirect("/student-signup")


# =========================================================
# BUSINESS SIGNUP
# =========================================================

@app.route("/business-signup", methods=["GET", "POST"])
def business_signup():
    if request.method == "GET":
        return render_template("business_signup.html")

    company_name = request.form.get("company_name", "").strip()
    contact_person = request.form.get("contact_person", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")
    industry = request.form.get("industry", "").strip()
    company_size = request.form.get("company_size", "").strip()
    location = request.form.get("location", "").strip()
    website = request.form.get("website", "").strip()
    registration_number = request.form.get("registration_number", "").strip()
    description = request.form.get("description", "").strip()
    project_details = request.form.get("project_details", "").strip()

    if not all([company_name, contact_person, email, phone, password, confirm_password, industry, company_size, location, description]):
        flash("Please fill all required fields.")
        return redirect("/business-signup")
    if password != confirm_password:
        flash("Passwords do not match.")
        return redirect("/business-signup")
    if len(password) < 8:
        flash("Password must be at least 8 characters.")
        return redirect("/business-signup")

    conn = get_db()
    if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
        conn.close()
        flash("This email is already registered. Please login.")
        return redirect("/business-signup")

    try:
        cursor = conn.execute(
            "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, 'business')",
            (company_name, email, generate_password_hash(password))
        )
        user_id = cursor.lastrowid
        conn.execute("""
            INSERT INTO business_profiles
            (user_id, company_name, industry, contact_person, contact_email, website, location, description, phone, company_size, registration_number, project_details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, company_name, industry, contact_person, email, website, location, description, phone, company_size, registration_number, project_details))
        conn.commit()
        session.clear()
        session["user_id"] = user_id
        session["name"] = company_name
        session["role"] = "business"
        conn.close()
        flash("Business account created successfully!")
        return redirect("/dashboard")
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        flash("Email already registered.")
        return redirect("/business-signup")


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_db()

        user = conn.execute("""
            SELECT * FROM users WHERE email = ?
        """, (email,)).fetchone()

        if user:

            stored_password = user["password"]
            password_correct = False

            try:

                password_correct = check_password_hash(
                    stored_password,
                    password
                )

            except ValueError:

                password_correct = False

            # Support legacy passwords
            if not password_correct and stored_password == password:

                new_password = generate_password_hash(password)

                conn.execute("""
                    UPDATE users
                    SET password = ?
                    WHERE id = ?
                """, (
                    new_password,
                    user["id"]
                ))

                conn.commit()
                password_correct = True

            if password_correct:

                session.clear()

                session["user_id"] = user["id"]
                session["name"] = user["name"]
                session["role"] = user["role"]

                conn.close()

                return redirect("/dashboard")

        conn.close()

        return "Invalid email or password!"

    return render_template("login.html")


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
@login_required
def dashboard():

    if session["role"] == "business":
        return render_template(
            "business_dashboard.html",
            name=session["name"]
        )

    return render_template(
        "dashboard.html",
        name=session["name"],
        role=session["role"]
    )


# =========================================================
# MANAGE ACCOUNTS
# =========================================================

@app.route("/manage-accounts")
@login_required
def manage_accounts():

    return render_template("manage_accounts.html")


# =========================================================
# STUDENT PROFILE
# =========================================================

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():

    user_id = session["user_id"]

    conn = get_db()

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        college = request.form.get("college", "").strip()
        course = request.form.get("course", "").strip()
        year = request.form.get("year", "").strip()
        semester = request.form.get("semester", "").strip()
        skills = request.form.get("skills", "").strip()
        about = request.form.get("about", "").strip()
        github = request.form.get("github", "").strip()
        linkedin = request.form.get("linkedin", "").strip()

        existing = conn.execute("""
            SELECT * FROM student_profiles
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if existing:

            conn.execute("""
                UPDATE student_profiles
                SET full_name=?, college=?, course=?, year=?,
                    semester=?, skills=?, about=?, github=?, linkedin=?
                WHERE user_id=?
            """, (
                full_name, college, course, year,
                semester, skills, about, github,
                linkedin, user_id
            ))

        else:

            conn.execute("""
                INSERT INTO student_profiles
                (user_id, full_name, college, course, year,
                 semester, skills, about, github, linkedin)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                user_id, full_name, college, course,
                year, semester, skills, about,
                github, linkedin
            ))

        conn.commit()
        conn.close()

        return redirect("/profile")

    profile_data = conn.execute("""
        SELECT * FROM student_profiles
        WHERE user_id = ?
    """, (user_id,)).fetchone()

    conn.close()

    fields = [
        "full_name", "college", "course", "year",
        "semester", "skills", "about", "github", "linkedin"
    ]

    completed = 0

    if profile_data:

        for field in fields:

            value = profile_data[field]

            if value and str(value).strip():
                completed += 1

    completion = int((completed / len(fields)) * 100)

    return render_template(
        "profile.html",
        profile=profile_data,
        completion=completion
    )


# =========================================================
# BUSINESS PROFILE
# =========================================================

@app.route("/business-profile", methods=["GET", "POST"])
@login_required
def business_profile():

    user_id = session["user_id"]

    conn = get_db()

    if request.method == "POST":

        company_name = request.form.get("company_name", "").strip()
        industry = request.form.get("industry", "").strip()
        contact_person = request.form.get("contact_person", "").strip()
        contact_email = request.form.get("contact_email", "").strip()
        website = request.form.get("website", "").strip()
        location = request.form.get("location", "").strip()
        description = request.form.get("description", "").strip()

        existing = conn.execute("""
            SELECT * FROM business_profiles
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if existing:

            conn.execute("""
                UPDATE business_profiles
                SET company_name=?, industry=?, contact_person=?,
                    contact_email=?, website=?, location=?, description=?
                WHERE user_id=?
            """, (
                company_name, industry, contact_person,
                contact_email, website, location,
                description, user_id
            ))

        else:

            conn.execute("""
                INSERT INTO business_profiles
                (user_id, company_name, industry, contact_person,
             contact_email, website, location, description)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                user_id, company_name, industry,
                contact_person, contact_email,
                website, location, description
            ))

        conn.commit()
        conn.close()

        return redirect("/business-profile")

    business_data = conn.execute("""
        SELECT * FROM business_profiles
        WHERE user_id = ?
    """, (user_id,)).fetchone()

    conn.close()

    fields = [
        "company_name", "industry", "contact_person",
        "contact_email", "website", "location", "description"
    ]

    completed = 0

    if business_data:

        for field in fields:

            value = business_data[field]

            if value and str(value).strip():
                completed += 1

    completion = int((completed / len(fields)) * 100)

    return render_template(
        "business_profile.html",
        business=business_data,
        completion=completion
    )


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect("/")


# =========================================================
# DELETE ACCOUNT
# =========================================================

@app.route("/delete-account", methods=["GET", "POST"])
@login_required
def delete_account():

    if request.method == "POST":

        password = request.form.get("password", "")
        user_id = session["user_id"]

        conn = get_db()

        user = conn.execute("""
            SELECT * FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if user and check_password_hash(user["password"], password):

            conn.execute("""
                DELETE FROM student_profiles
                WHERE user_id = ?
            """, (user_id,))

            conn.execute("""
                DELETE FROM business_profiles
                WHERE user_id = ?
            """, (user_id,))

            conn.execute("""
                DELETE FROM users
                WHERE id = ?
            """, (user_id,))

            conn.commit()
            conn.close()

            session.clear()

            return redirect("/signup")

        conn.close()

        return "Incorrect password! Account not deleted."

    return render_template("delete_account.html")
# =========================================================
# POST PROJECT
# =========================================================

@app.route("/post-project", methods=["GET", "POST"])
@login_required
@role_required("business")
def post_project():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        category = request.form.get("category", "").strip()
        description = request.form.get("description", "").strip()
        skills = request.form.get("skills", "").strip()
        duration = request.form.get("duration", "").strip()
        stipend = request.form.get("stipend", "").strip()
        students_required = request.form.get("students_required", 1)
        deadline = request.form.get("deadline", "").strip()

        if not title or not description:
            return "Project title and description are required!"

        try:
            students_required = int(students_required)
            if students_required < 1:
                students_required = 1
        except ValueError:
            students_required = 1

        conn = get_db()

        conn.execute("""
            INSERT INTO projects
            (business_id, title, category, description,
             skills_required, duration, stipend,
             students_required, deadline, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)
        """, (
            session["user_id"],
            title,
            category,
            description,
            skills,
            duration,
            stipend,
            students_required,
            deadline,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()
        conn.close()

        return redirect("/my-projects")

    return render_template("post_project.html")


# =========================================================
# EXPLORE PROJECTS
# =========================================================

@app.route("/explore-projects")
@login_required
def explore_projects():

    search = request.args.get("search", "").strip()
    category = request.args.get("category", "").strip()

    conn = get_db()

    query = """
        SELECT projects.*,
               business_profiles.company_name
        FROM projects
        LEFT JOIN business_profiles
        ON projects.business_id = business_profiles.user_id
        WHERE projects.status = 'Open'
    """

    params = []

    if search:

        query += """
            AND (
                projects.title LIKE ?
                OR projects.description LIKE ?
                OR projects.skills_required LIKE ?
            )
        """

        search_term = f"%{search}%"

        params.extend([
            search_term,
            search_term,
            search_term
        ])

    if category:

        query += " AND projects.category = ?"
        params.append(category)

    query += " ORDER BY projects.id DESC"

    projects = conn.execute(query, params).fetchall()

    conn.close()

    return render_template(
        "explore_projects.html",
        projects=projects,
        search=search,
        category=category
    )


# =========================================================
# PROJECT DETAILS
# =========================================================

@app.route("/project-details/<int:project_id>")
@login_required
def project_details(project_id):

    conn = get_db()

    project = conn.execute("""
        SELECT projects.*,
               business_profiles.company_name,
               business_profiles.location,
               business_profiles.industry
        FROM projects
        LEFT JOIN business_profiles
        ON projects.business_id = business_profiles.user_id
        WHERE projects.id = ?
    """, (project_id,)).fetchone()

    if not project:

        conn.close()
        return "Project not found!", 404

    applied = False

    if session.get("role") == "student":

        application = conn.execute("""
            SELECT id FROM applications
            WHERE project_id = ? AND student_id = ?
        """, (
            project_id,
            session["user_id"]
        )).fetchone()

        applied = application is not None

    conn.close()

    return render_template(
        "project_details.html",
        project=project,
        applied=applied
    )


# =========================================================
# APPLY TO PROJECT
# =========================================================

@app.route("/apply/<int:project_id>", methods=["GET", "POST"])
@login_required
@role_required("student")
def apply_project(project_id):

    conn = get_db()

    project = conn.execute("""
        SELECT * FROM projects
        WHERE id = ? AND status = 'Open'
    """, (project_id,)).fetchone()

    if not project:

        conn.close()
        return "Project is no longer available!", 404

    if request.method == "POST":

        cover_letter = request.form.get("cover_letter", "").strip()

        already_applied = conn.execute("""
            SELECT id FROM applications
            WHERE project_id = ? AND student_id = ?
        """, (
            project_id,
            session["user_id"]
        )).fetchone()

        if already_applied:

            conn.close()
            return "You have already applied for this project!"

        conn.execute("""
            INSERT INTO applications
            (project_id, student_id, cover_letter, status, applied_at)
            VALUES (?, ?, ?, 'Pending', ?)
        """, (
            project_id,
            session["user_id"],
            cover_letter,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        conn.commit()

        business_id = project["business_id"]

        conn.close()

        create_notification(
            business_id,
            f"{session['name']} applied for your project: {project['title']}",
            "/manage-applications"
        )

        return redirect("/my-applications")

    conn.close()

    return render_template(
        "project_details.html",
        project=project,
        applied=False
    )


# =========================================================
# MY APPLICATIONS
# =========================================================

@app.route("/my-applications")
@login_required
@role_required("student")
def my_applications():

    conn = get_db()

    applications = conn.execute("""
        SELECT applications.*,
               projects.title,
               projects.category,
               projects.business_id,
               business_profiles.company_name
        FROM applications
        JOIN projects
        ON applications.project_id = projects.id
        LEFT JOIN business_profiles
        ON projects.business_id = business_profiles.user_id
        WHERE applications.student_id = ?
        ORDER BY applications.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "my_applications.html",
        applications=applications
    )


# =========================================================
# MANAGE APPLICATIONS
# =========================================================

@app.route("/manage-applications")
@login_required
@role_required("business")
def manage_applications():

    conn = get_db()

    applications = conn.execute("""
        SELECT applications.*,
               users.name AS student_name,
               users.email AS student_email,
               projects.title AS project_title,
               student_profiles.skills,
               student_profiles.college,
               student_profiles.course
        FROM applications
        JOIN projects
        ON applications.project_id = projects.id
        JOIN users
        ON applications.student_id = users.id
        LEFT JOIN student_profiles
        ON applications.student_id = student_profiles.user_id
        WHERE projects.business_id = ?
        ORDER BY applications.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "manage_applications.html",
        applications=applications
    )


# =========================================================
# ACCEPT / REJECT APPLICATION
# =========================================================

@app.route("/application-status/<int:application_id>/<status>",
           methods=["POST"])
@login_required
@role_required("business")
def application_status(application_id, status):

    if status not in ["Accepted", "Rejected"]:
        return "Invalid status!", 400

    conn = get_db()

    application = conn.execute("""
        SELECT applications.*,
               projects.business_id,
               projects.title AS project_title
        FROM applications
        JOIN projects
        ON applications.project_id = projects.id
        WHERE applications.id = ?
    """, (application_id,)).fetchone()

    if not application:

        conn.close()
        return "Application not found!", 404

    if application["business_id"] != session["user_id"]:

        conn.close()
        return "Unauthorized!", 403

    if application["status"] != "Pending":

        conn.close()
        return "Application has already been processed!"

    if status == "Accepted":

        accepted_count = conn.execute("""
            SELECT COUNT(*) AS total
            FROM applications
            WHERE project_id = ? AND status = 'Accepted'
        """, (application["project_id"],)).fetchone()["total"]

        project = conn.execute("""
            SELECT students_required
            FROM projects
            WHERE id = ?
        """, (application["project_id"],)).fetchone()

        if accepted_count >= project["students_required"]:

            conn.close()
            return "Required student positions are already filled!"

    conn.execute("""
        UPDATE applications
        SET status = ?
        WHERE id = ?
    """, (
        status,
        application_id
    ))

    # If accepted student limit reached, close project
    if status == "Accepted":

        accepted_count = conn.execute("""
            SELECT COUNT(*) AS total
            FROM applications
            WHERE project_id = ? AND status = 'Accepted'
        """, (application["project_id"],)).fetchone()["total"]

        project = conn.execute("""
            SELECT students_required
            FROM projects
            WHERE id = ?
        """, (application["project_id"],)).fetchone()

        if accepted_count >= project["students_required"]:

            conn.execute("""
                UPDATE projects
                SET status = 'Filled'
                WHERE id = ?
            """, (application["project_id"],))

    conn.commit()

    student_id = application["student_id"]
    project_title = application["project_title"]

    conn.close()

    create_notification(
        student_id,
        f"Your application for '{project_title}' has been {status.lower()}.",
        "/my-applications"
    )

    return redirect("/manage-applications")


# =========================================================
# SUBMIT WORK
# =========================================================

@app.route("/submit-work/<int:application_id>", methods=["GET", "POST"])
@login_required
@role_required("student")
def submit_work(application_id):

    conn = get_db()

    application = conn.execute("""
        SELECT applications.*,
               projects.title AS project_title
        FROM applications
        JOIN projects
        ON applications.project_id = projects.id
        WHERE applications.id = ?
          AND applications.student_id = ?
          AND applications.status = 'Accepted'
    """, (
        application_id,
        session["user_id"]
    )).fetchone()

    if not application:

        conn.close()
        return "Application not found or not accepted!", 404

    submission = conn.execute("""
        SELECT * FROM submissions
        WHERE application_id = ?
    """, (application_id,)).fetchone()

    if submission and submission["review_status"] != "Revision":

        conn.close()
        return "Submission already submitted and cannot be edited.", 403

    if request.method == "POST":

        submission_link = request.form.get("submission_link", "").strip()
        technologies = request.form.get("technologies", "").strip()
        description = request.form.get("description", "").strip()
        notes = request.form.get("notes", "").strip()

        if not submission_link or not description:

            conn.close()
            return "Submission link and description are required!"

        if submission:

            conn.execute("""
                UPDATE submissions
                SET submission_link=?,
                    technologies=?,
                    description=?,
                    notes=?,
                    review_status='Pending',
                    submitted_at=?
                WHERE application_id=?
            """, (
                submission_link,
                technologies,
                description,
                notes,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                application_id
            ))

        else:

            conn.execute("""
                INSERT INTO submissions
                (application_id, submission_link, technologies,
                 description, notes, review_status, submitted_at)
                VALUES (?, ?, ?, ?, ?, 'Pending', ?)
            """, (
                application_id,
                submission_link,
                technologies,
                description,
                notes,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

        business_id = conn.execute("""
            SELECT business_id
            FROM projects
            WHERE id = ?
        """, (application["project_id"],)).fetchone()["business_id"]

        conn.commit()
        conn.close()

        create_notification(
            business_id,
            f"Work submitted for project: {application['project_title']}",
            "/review-submission"
        )

        return redirect("/my-applications")

    conn.close()

    return render_template(
        "submit_work.html",
        application=application,
        submission=submission
    )


# =========================================================
# REVIEW SUBMISSION
# =========================================================

@app.route("/review-submission", methods=["GET"])
@login_required
@role_required("business")
def review_submission_list():

    conn = get_db()

    submissions = conn.execute("""
        SELECT submissions.*,
               applications.student_id,
               applications.project_id,
               users.name AS student_name,
               projects.title AS project_title
        FROM submissions
        JOIN applications
        ON submissions.application_id = applications.id
        JOIN projects
        ON applications.project_id = projects.id
        JOIN users
        ON applications.student_id = users.id
        WHERE projects.business_id = ?
        ORDER BY submissions.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "review_submission.html",
        submissions=submissions
    )


@app.route("/review-submission/<int:submission_id>",
           methods=["GET", "POST"])
@login_required
@role_required("business")
def review_submission(submission_id):

    conn = get_db()

    submission = conn.execute("""
        SELECT submissions.*,
               applications.student_id,
               applications.project_id,
               projects.business_id,
               projects.title AS project_title,
               users.name AS student_name
        FROM submissions
        JOIN applications
        ON submissions.application_id = applications.id
        JOIN projects
        ON applications.project_id = projects.id
        JOIN users
        ON applications.student_id = users.id
        WHERE submissions.id = ?
    """, (submission_id,)).fetchone()

    if not submission:

        conn.close()
        return "Submission not found!", 404

    if submission["business_id"] != session["user_id"]:

        conn.close()
        return "Unauthorized!", 403

    if request.method == "POST":

        score = request.form.get("score", 0)
        feedback = request.form.get("feedback", "").strip()
        decision = request.form.get("decision", "").strip()

        try:
            score = int(score)
        except ValueError:
            score = 0

        if score < 0 or score > 100:

            conn.close()
            return "Score must be between 0 and 100!"

        if decision not in ["Approved", "Revision", "Rejected"]:

            conn.close()
            return "Invalid review decision!"

        conn.execute("""
            UPDATE submissions
            SET score=?,
                feedback=?,
                review_status=?,
                reviewed_at=?
            WHERE id=?
        """, (
            score,
            feedback,
            decision,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            submission_id
        ))

        # Complete application on approval
        if decision == "Approved":

            conn.execute("""
                UPDATE applications
                SET status='Completed'
                WHERE id=?
            """, (submission["application_id"],))

            # Record skills from student profile
            profile = conn.execute("""
                SELECT skills
                FROM student_profiles
                WHERE user_id = ?
            """, (submission["student_id"],)).fetchone()

            if profile and profile["skills"]:

                skill_list = [
                    skill.strip()
                    for skill in profile["skills"].split(",")
                    if skill.strip()
                ]

                for skill in skill_list:

                    conn.execute("""
                        INSERT INTO skill_records
                        (student_id, skill_name, score,
                         project_id, created_at)
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        submission["student_id"],
                        skill,
                        score,
                        submission["project_id"],
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    ))

        conn.commit()

        student_id = submission["student_id"]
        project_title = submission["project_title"]

        conn.close()

        create_notification(
            student_id,
            f"Your work for '{project_title}' has been reviewed. Status: {decision}. Score: {score}/100.",
            "/skill-analysis"
        )

        return redirect("/my-projects")

    conn.close()

    return render_template(
        "review_submission.html",
        submission=submission
    )


# =========================================================
# MY PROJECTS (BUSINESS)
# =========================================================

@app.route("/my-projects")
@login_required
@role_required("business")
def my_projects():

    conn = get_db()

    projects = conn.execute("""
        SELECT projects.*,
               COUNT(applications.id) AS application_count
        FROM projects
        LEFT JOIN applications
        ON projects.id = applications.project_id
        WHERE projects.business_id = ?
        GROUP BY projects.id
        ORDER BY projects.id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        "my_projects.html",
        projects=projects
    )


# =========================================================
# NOTIFICATIONS
# =========================================================

@app.route("/notifications")
@login_required
def notifications():

    conn = get_db()

    notifications_data = conn.execute("""
        SELECT * FROM notifications
        WHERE user_id = ?
        ORDER BY id DESC
    """, (session["user_id"],)).fetchall()

    unread_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM notifications
        WHERE user_id = ? AND is_read = 0
    """, (session["user_id"],)).fetchone()["total"]

    conn.close()

    return render_template(
        "notifications.html",
        notifications=notifications_data,
        unread_count=unread_count
    )


@app.route("/mark-notification/<int:notification_id>", methods=["POST"])
@login_required
def mark_notification(notification_id):

    conn = get_db()

    conn.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE id = ? AND user_id = ?
    """, (
        notification_id,
        session["user_id"]
    ))

    conn.commit()
    conn.close()

    return redirect("/notifications")


@app.route("/mark-all-notifications", methods=["POST"])
@login_required
def mark_all_notifications():

    conn = get_db()

    conn.execute("""
        UPDATE notifications
        SET is_read = 1
        WHERE user_id = ?
    """, (session["user_id"],))

    conn.commit()
    conn.close()

    return redirect("/notifications")


# =========================================================
# SKILL ANALYSIS
# =========================================================

@app.route("/skill-analysis")
@login_required
@role_required("student")
def skill_analysis():

    conn = get_db()

    skills_data = conn.execute("""
        SELECT skill_name,
               AVG(score) AS average_score,
               COUNT(*) AS project_count
        FROM skill_records
        WHERE student_id = ?
        GROUP BY skill_name
        ORDER BY average_score DESC
    """, (session["user_id"],)).fetchall()

    completed_projects = conn.execute("""
        SELECT COUNT(*) AS total
        FROM applications
        WHERE student_id = ?
          AND status = 'Completed'
    """, (session["user_id"],)).fetchone()["total"]

    total_skills = len(skills_data)

    overall_score = 0

    if skills_data:

        overall_score = round(
            sum(row["average_score"] for row in skills_data)
            / len(skills_data)
        )

    verified_skills = [
        row["skill_name"] for row in skills_data
    ]

    conn.close()

    return render_template(
        "skill_analysis.html",
        skills=skills_data,
        completed_projects=completed_projects,
        total_skills=total_skills,
        overall_score=overall_score,
        verified_skills=verified_skills
    )


# =========================================================
# FINAL APPLICATION RUN
# =========================================================

# Initialize database for both local and Render server
init_db()

if __name__ == "__main__":
    app.run(debug=True)