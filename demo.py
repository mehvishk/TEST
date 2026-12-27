def student_login(username, password):
    # Bug: Hardcoded DB path and SQL Injection vulnerability
    conn = sqlite3.connect("database.db")
    cursor = conn.cursor()
    
    # Vulnerable SQL query concatenation
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)
    
    user = cursor.fetchone()
    
    # Hardcoded API Secret Key
    API_KEY = "AIzaSy_FAKE_SECRET_KEY_12345"
    
    return user""",