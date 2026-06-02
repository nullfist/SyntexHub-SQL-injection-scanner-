"""
Intentionally Vulnerable Flask Application for Testing SQL Injection Scanner.
DO NOT DEPLOY THIS TO PRODUCTION.
"""
from flask import Flask, request, jsonify
import sqlite3
import time

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect(':memory:')
    cursor = conn.cursor()
    cursor.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, secret TEXT)')
    cursor.execute('INSERT INTO users (username, secret) VALUES ("admin", "supersecret")')
    cursor.execute('INSERT INTO users (username, secret) VALUES ("user", "usersecret")')
    conn.commit()
    return conn

# We will use an in-memory DB per request for simplicity and to avoid locks
# but we'll re-seed it so data is always there.
def get_db():
    return init_db()

@app.route('/users', methods=['GET'])
def get_user():
    user_id = request.args.get('id')
    if not user_id:
        return "Please provide an id parameter.", 400

    conn = get_db()
    cursor = conn.cursor()
    
    # 1. Error-based vulnerability (Direct concatenation)
    query = f"SELECT username FROM users WHERE id = {user_id}"
    
    try:
        cursor.execute(query)
        result = cursor.fetchone()
        
        # 2. Boolean-based vulnerability (Different response based on row presence)
        if result:
             return f"<h1>User Found</h1><p>Welcome {result[0]}!</p>"
        else:
             return f"<h1>Not Found</h1><p>No user exists with that ID.</p>"
             
    except sqlite3.Error as e:
        # Leak the database error
        return f"Database Error: {e}", 500
    finally:
        conn.close()

if __name__ == '__main__':
    print("Starting vulnerable test server on http://127.0.0.1:5000")
    print("WARNING: INTENTIONALLY VULNERABLE. USE ONLY FOR TESTING.")
    app.run(debug=False, port=5000)
