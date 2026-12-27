from agents import run_devagent_audit

# Secure test case
sample_clean_code = """
import os
import sqlite3

def login(username, password_hash):
    db_path = os.getenv("DATABASE_URL", "database.db")
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        query = "SELECT id, username FROM users WHERE username = ? AND password_hash = ?"
        cursor.execute(query, (username, password_hash))
        return cursor.fetchone()
"""

print("🚀 Testing DevAgent Multi-Agent Workflow...\n")
report = run_devagent_audit(sample_clean_code)

print("\n" + "=" * 50)
print("  FINAL AGENT REPORT OUTPUT")
print("=" * 50 + "\n")
print(report)