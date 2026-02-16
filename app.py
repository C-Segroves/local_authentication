import os
import bcrypt
import psycopg2
import jwt
from datetime import datetime, timedelta
from flask import Flask, request, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)

# Load from environment (all secrets should come this way)
DB_HOST     = os.getenv('DB_HOST',     'host.docker.internal')
DB_PORT     = int(os.getenv('DB_PORT', 5432))
DB_NAME     = os.getenv('DB_NAME')
DB_USER     = os.getenv('DB_USER')
DB_PASSWORD = os.getenv('DB_PASSWORD')
JWT_SECRET  = os.getenv('JWT_SECRET')

if not all([DB_NAME, DB_USER, DB_PASSWORD, JWT_SECRET]):
    raise ValueError("Missing required environment variables (DB_*, JWT_SECRET)")

SERVER_HOST = os.getenv('SERVER_HOST', '0.0.0.0')
SERVER_PORT = int(os.getenv('SERVER_PORT', 5000))

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

def get_db_connection():
    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASSWORD
    )

def init_db():
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id              SERIAL          PRIMARY KEY,
                username        VARCHAR(50)     UNIQUE NOT NULL,
                password_hash   VARCHAR(255)    NOT NULL,
                role            VARCHAR(20)     NOT NULL DEFAULT 'user',
                created_at      TIMESTAMPTZ     DEFAULT NOW(),
                last_login      TIMESTAMPTZ
            )
        """)
        conn.commit()

        cur.execute("SELECT COUNT(*) FROM users")
        count = cur.fetchone()[0]

        if count == 0:
            print("Auth DB initialized — users table created (currently empty)")
        else:
            print(f"Auth DB ready — {count} existing user(s) found")

    except Exception as e:
        print(f"Warning during DB init: {e}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

# ────────────────────────────────────────────────
# Routes
# ────────────────────────────────────────────────

@app.route('/register', methods=['POST'])
def register():
    # Optional — you can disable/remove after creating your first user
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'user')

    if not username or not password:
        return jsonify({"success": False, "error": "missing fields"}), 400

    hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
            (username, hashed, role)
        )
        conn.commit()
        return jsonify({"success": True, "message": "user created"})
    except psycopg2.IntegrityError:
        return jsonify({"success": False, "error": "username already exists"}), 400
    finally:
        cur.close()
        conn.close()


@app.route('/login', methods=['POST'])
@limiter.limit("10 per minute")
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({"success": False, "error": "missing fields"}), 400

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT password_hash, role, id FROM users WHERE username = %s", (username,))
    user = cur.fetchone()
    cur.close()
    conn.close()

    if user and bcrypt.checkpw(password.encode('utf-8'), user[0].encode('utf-8')):
        # Optional: update last_login
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("UPDATE users SET last_login = NOW() WHERE id = %s", (user[2],))
        conn.commit()
        cur.close()
        conn.close()

        token = jwt.encode({
            'username': username,
            'role': user[1],
            'exp': datetime.utcnow() + timedelta(hours=24)
        }, JWT_SECRET, algorithm='HS256')

        return jsonify({"success": True, "token": token, "role": user[1]})
    return jsonify({"success": False, "error": "invalid credentials"}), 401


@app.route('/verify', methods=['POST'])
def verify():
    data = request.get_json()
    token = data.get('token')

    if not token:
        return jsonify({"success": False, "error": "missing token"}), 400

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
        return jsonify({
            "success": True,
            "username": payload['username'],
            "role": payload['role']
        })
    except jwt.ExpiredSignatureError:
        return jsonify({"success": False, "error": "token expired"}), 401
    except jwt.InvalidTokenError:
        return jsonify({"success": False, "error": "invalid token"}), 401


if __name__ == '__main__':
    init_db()
    print(f"Auth server starting → http://{SERVER_HOST}:{SERVER_PORT}")
    app.run(host=SERVER_HOST, port=SERVER_PORT, debug=False)