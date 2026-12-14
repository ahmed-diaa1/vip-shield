"""Create (or promote) an administrator.   python scripts/create_admin.py admin@example.com "Admin Name" """
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import db, security  # noqa: E402

email, name = sys.argv[1].lower(), (sys.argv[2] if len(sys.argv) > 2 else "Administrator")
db.init_db()
with db.connect() as c:
    row = c.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
    if row:
        c.execute("UPDATE users SET role='admin' WHERE id=?", (row["id"],))
        print("Promoted existing user to admin.")
    else:
        pw = getpass.getpass("Password: ")
        problems = security.password_problems(pw, email)
        if problems:
            raise SystemExit("Weak password: " + ", ".join(problems))
        c.execute("INSERT INTO users(email,name,pw_hash,role,lang,created_at) VALUES(?,?,?,?,?,?)",
                  (email, name, security.hash_password(pw), "admin", "ar", db.now()))
        print("Admin created.")
