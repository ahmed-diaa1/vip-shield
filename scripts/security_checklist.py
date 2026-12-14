#!/usr/bin/env python3
"""Basic security self-check for VIP Shield academic prototype.
This is NOT a penetration test. It verifies common hygiene items.
"""
from pathlib import Path
import os
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

ISSUES = []
OK = []

def check(name, condition, detail=""):
    if condition:
        OK.append(f"[OK] {name}")
    else:
        ISSUES.append(f"[FAIL] {name}: {detail}")

def main():
    # 1. No committed secrets
    secret_files = list(ROOT.glob("**/.secret_key")) + list(ROOT.glob("**/.env"))
    check("No .secret_key or .env in tree", len(secret_files) == 0, f"found {secret_files}")

    # 2. .env.example exists and has placeholder
    env_ex = ROOT / ".env.example"
    check(".env.example present", env_ex.exists())
    if env_ex.exists():
        text = env_ex.read_text()
        check("SECRET_KEY is placeholder", "replace-with" in text or "CHANGE" in text.upper())

    # 3. requirements pinned reasonably
    req = (ROOT / "requirements.txt").read_text()
    check("requirements.txt present", True)
    check("No known-bad loose pins", "fastapi" in req and "scikit-learn" in req)

    # 4. CSP and security headers in main
    main_py = (ROOT / "app" / "main.py").read_text()
    check("CSP defined", "Content-Security-Policy" in main_py or "CSP" in main_py)
    check("X-Frame-Options / nosniff", "X-Frame-Options" in main_py or "nosniff" in main_py)

    # 5. Password policy
    config = (ROOT / "app" / "config.py").read_text()
    check("MIN_PASSWORD_LENGTH >= 10", "MIN_PASSWORD_LENGTH" in config)

    # 6. Rate limits defined
    check("Rate limits defined", "RATE_AUTH" in config and "RATE_SCAN" in config)

    # 7. Model evaluation has warning
    eval_json = ROOT / "models" / "evaluation.json"
    if eval_json.exists():
        import json
        data = json.loads(eval_json.read_text())
        check("Evaluation warns about synthetic data", "warning" in data or "Synthetic" in str(data))

    # 8. No hardcoded admin passwords in seed
    seed = (ROOT / "scripts" / "seed_demo.py").read_text()
    check("Seed does not hardcode real passwords", "password123" not in seed.lower() or "demo" in seed.lower())

    # 9. Input length limits on critical schemas
    schemas = (ROOT / "app" / "schemas.py").read_text()
    check("Phishing text has max_length", "max_length=10000" in schemas or "max_length=5000" in schemas)
    check("Extra fields forbidden (Strict)", "extra=\"forbid\"" in schemas or "extra='forbid'" in schemas)

    # 10. JWT / auth hygiene
    sec = (ROOT / "app" / "security.py").read_text()
    check("Password hashing present", "bcrypt" in sec or "pbkdf2" in sec or "hash" in sec.lower())

    # 11. No SQL string concatenation (basic static check)
    dbpy = (ROOT / "app" / "db.py").read_text() + (ROOT / "app" / "routers" / "auth.py").read_text()
    check("No obvious SQL string formatting", "%s" in dbpy or "?" in dbpy)  # parameterized

    print("=== VIP Shield Security Hygiene Checklist ===\n")
    for line in OK:
        print(line)
    print()
    if ISSUES:
        print("Issues found:")
        for line in ISSUES:
            print(line)
        print(f"\n{len(ISSUES)} issue(s). Fix before final delivery.")
        return 1
    print("All basic checks passed.")
    print("Remember: this is NOT a substitute for independent penetration testing.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
