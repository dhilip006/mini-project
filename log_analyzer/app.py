from flask import Flask, render_template, request, redirect, session, url_for
import sqlite3

app = Flask(__name__)
app.secret_key = "cybersecretkey"

# Database connection
def get_db():
    return sqlite3.connect("database.db")

# Initialize database
def init_db():
    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT
    )
    """)

    db.commit()
    db.close()

init_db()

# Log analysis logic
def analyze_log(log):
    threats = ["failed", "unauthorized", "attack", "error", "denied", "malware"]
    for t in threats:
        if t.lower() in log.lower():
            return "❌ NOT SAFE - Potential Threat Detected"
    return "✅ SAFE - No Threats Found"

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form["username"]
        pwd = request.form["password"]

        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT * FROM users WHERE username=? AND password=?", (user, pwd))
        result = cursor.fetchone()
        db.close()

        if result:
            session["user"] = user
            session["role"] = result[3]
            return redirect("/dashboard")
        else:
            return "Invalid Login"

    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        user = request.form["username"]
        pwd = request.form["password"]
        role = request.form["role"]

        try:
            db = get_db()
            cursor = db.cursor()
            cursor.execute("INSERT INTO users VALUES (NULL,?,?,?)", (user, pwd, role))
            db.commit()
            db.close()
            return redirect("/")
        except:
            return "User already exists"

    return render_template("register.html")

@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    if "user" not in session:
        return redirect("/")

    result = ""
    if request.method == "POST":
        log = request.form["log"]
        result = analyze_log(log)

    return render_template("dashboard.html", result=result)

@app.route("/admin")
def admin():
    if session.get("role") != "admin":
        return "Access Denied"

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, username, role FROM users")
    users = cursor.fetchall()
    db.close()

    return render_template("admin.html", users=users)

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(debug=True)
