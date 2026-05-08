from flask import Flask, render_template, redirect, url_for, request, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet
from functools import wraps
import sqlite3
import os

app = Flask(__name__)
app.secret_key = 'supersecretkey_swe210_project'

DB_PATH = 'database.db'
KEY_FILE = 'fernet.key'

# ============================================================
# ENCRYPTION KEY SETUP  (Week 10 - Symmetric Encryption)
# ============================================================
if os.path.exists(KEY_FILE):
    with open(KEY_FILE, 'rb') as f:
        fernet_key = f.read()
else:
    fernet_key = Fernet.generate_key()
    with open(KEY_FILE, 'wb') as f:
        f.write(fernet_key)

fernet = Fernet(fernet_key)

def encrypt_data(text):
    return fernet.encrypt(text.encode()).decode()

def decrypt_data(token):
    try:
        return fernet.decrypt(token.encode()).decode()
    except Exception:
        return "[cannot decrypt]"

# ============================================================
# DATABASE
# ============================================================
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role     TEXT NOT NULL DEFAULT 'user',
        phone    TEXT,
        email    TEXT
    )''')
    if not c.execute("SELECT id FROM users WHERE username='admin'").fetchone():
        c.execute("INSERT INTO users (username,password,role,phone,email) VALUES (?,?,?,?,?)", (
            'admin',
            generate_password_hash('Admin@123'),
            'admin',
            encrypt_data('0500000000'),
            encrypt_data('admin@secureapp.com')
        ))
    conn.commit()
    conn.close()

# ============================================================
# DECORATORS  (Access Control / RBAC)
# ============================================================
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('You must log in first!', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('You must log in first!', 'warning')
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            return render_template('403.html'), 403
        return f(*args, **kwargs)
    return decorated

# ============================================================
# ROUTES
# ============================================================
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()
        phone    = request.form['phone'].strip()
        email    = request.form['email'].strip()
        if not username or not password:
            flash('Username and password are required.', 'error')
            return redirect(url_for('register'))
        conn = get_db()
        if conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone():
            flash('Username already taken.', 'error')
            conn.close()
            return redirect(url_for('register'))
        conn.execute("INSERT INTO users (username,password,role,phone,email) VALUES (?,?,?,?,?)", (
            username,
            generate_password_hash(password),   # hashing with salt
            'user',
            encrypt_data(phone) if phone else '',
            encrypt_data(email) if email else ''
        ))
        conn.commit()
        conn.close()
        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role']     = user['role']
            flash(f"Welcome, {user['username']}!", 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid username or password.', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
    conn.close()
    phone = decrypt_data(user['phone']) if user['phone'] else 'N/A'
    email = decrypt_data(user['email']) if user['email'] else 'N/A'
    return render_template('dashboard.html', user=user, phone=phone, email=email)

@app.route('/admin')
@admin_required
def admin():
    conn = get_db()
    users = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    users_display = []
    for u in users:
        users_display.append({
            'id':            u['id'],
            'username':      u['username'],
            'role':          u['role'],
            'phone':         decrypt_data(u['phone']) if u['phone'] else 'N/A',
            'email':         decrypt_data(u['email']) if u['email'] else 'N/A',
            'password_hash': u['password']
        })
    return render_template('admin.html', users=users_display)

if __name__ == '__main__':
    init_db()
    app.run(debug=True)
