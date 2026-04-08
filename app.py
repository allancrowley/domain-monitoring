import json
import os
import re
import threading
from urllib.parse import urlparse

from flask import Flask, render_template, request, redirect, url_for, session, flash

from monitor import scan_domains

app = Flask(__name__)
app.secret_key = 'nordic-domain-monitor-secret-key'

USERS_FILE = 'users.json'
_file_lock = threading.Lock()


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------

def load_users():
    if not os.path.exists(USERS_FILE):
        return []
    with open(USERS_FILE, 'r') as f:
        return json.load(f)


def save_users(users):
    with _file_lock:
        with open(USERS_FILE, 'w') as f:
            json.dump(users, f, indent=2)


def domains_file(username):
    return f'{username}_domains.json'


def load_domains(username):
    path = domains_file(username)
    if not os.path.exists(path):
        return []
    with open(path, 'r') as f:
        return json.load(f)


def save_domains(username, domains):
    with _file_lock:
        with open(domains_file(username), 'w') as f:
            json.dump(domains, f, indent=2)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
)


def normalize_and_validate(raw):
    """
    Accept bare domains or full URLs.
    Returns (is_valid: bool, domain: str).
    """
    raw = raw.strip()
    if not raw:
        return False, raw
    if not raw.startswith(('http://', 'https://')):
        raw = 'http://' + raw
    parsed = urlparse(raw)
    domain = parsed.netloc.split(':')[0].lower()
    return bool(_DOMAIN_RE.match(domain)), domain


# ---------------------------------------------------------------------------
# Auth decorator
# ---------------------------------------------------------------------------

def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'username' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not password:
            flash('Username and password are required.', 'error')
            return render_template('register.html')

        if not re.match(r'^[a-zA-Z0-9_]{3,32}$', username):
            flash('Username must be 3–32 characters (letters, numbers, underscores).', 'error')
            return render_template('register.html')

        users = load_users()
        if any(u['username'] == username for u in users):
            flash('Username already taken.', 'error')
            return render_template('register.html')

        users.append({'username': username, 'password': password})
        save_users(users)
        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        users = load_users()
        user = next(
            (u for u in users if u['username'] == username and u['password'] == password),
            None
        )

        if user:
            session['username'] = username
            return redirect(url_for('dashboard'))
        flash('Invalid username or password.', 'error')

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    domains = load_domains(session['username'])
    live = sum(1 for d in domains if d.get('status') == 'Live')
    down = sum(1 for d in domains if d.get('status', '').startswith('Down'))
    return render_template(
        'dashboard.html',
        domains=domains,
        username=session['username'],
        total=len(domains),
        live=live,
        down=down
    )


@app.route('/add_domain', methods=['POST'])
@login_required
def add_domain():
    raw = request.form.get('domain', '').strip()
    is_valid, domain = normalize_and_validate(raw)

    if not is_valid:
        flash(f'Invalid domain format: "{raw}"', 'error')
        return redirect(url_for('dashboard'))

    domains = load_domains(session['username'])

    if any(d['domain'] == domain for d in domains):
        flash(f'{domain} is already in your list.', 'error')
        return redirect(url_for('dashboard'))

    new_entry = {
        'domain': domain,
        'status': 'Pending',
        'ssl_expiration': 'N/A',
        'ssl_issuer': 'N/A',
        'last_checked': 'Never'
    }
    scanned = scan_domains([new_entry])
    domains.append(scanned[0])
    save_domains(session['username'], domains)

    flash(f'{domain} added and scanned successfully.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/bulk_upload', methods=['POST'])
@login_required
def bulk_upload():
    if 'file' not in request.files or request.files['file'].filename == '':
        flash('No file selected.', 'error')
        return redirect(url_for('dashboard'))

    file = request.files['file']
    if not file.filename.endswith('.txt'):
        flash('Only .txt files are accepted.', 'error')
        return redirect(url_for('dashboard'))

    content = file.read().decode('utf-8', errors='ignore')
    lines = [l.strip() for l in content.splitlines() if l.strip()]

    if len(lines) > 100:
        flash('Maximum 100 domains per upload. Only the first 100 will be processed.', 'error')
        lines = lines[:100]

    domains = load_domains(session['username'])
    existing = {d['domain'] for d in domains}

    new_entries = []
    invalid_count = 0
    duplicate_count = 0

    for line in lines:
        is_valid, domain = normalize_and_validate(line)
        if not is_valid:
            invalid_count += 1
        elif domain in existing:
            duplicate_count += 1
        else:
            new_entries.append({
                'domain': domain,
                'status': 'Pending',
                'ssl_expiration': 'N/A',
                'ssl_issuer': 'N/A',
                'last_checked': 'Never'
            })
            existing.add(domain)

    if new_entries:
        scanned = scan_domains(new_entries)
        domains.extend(scanned)
        save_domains(session['username'], domains)

    parts = [f'{len(new_entries)} domain(s) added and scanned']
    if duplicate_count:
        parts.append(f'{duplicate_count} duplicate(s) skipped')
    if invalid_count:
        parts.append(f'{invalid_count} invalid entry(s) skipped')

    category = 'success' if new_entries else 'error'
    flash('. '.join(parts) + '.', category)
    return redirect(url_for('dashboard'))


@app.route('/scan', methods=['POST'])
@login_required
def scan():
    domains = load_domains(session['username'])
    if not domains:
        flash('No domains to scan.', 'error')
        return redirect(url_for('dashboard'))

    updated = scan_domains(domains)
    save_domains(session['username'], updated)
    flash(f'Scan complete — {len(updated)} domain(s) checked.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/delete_domain', methods=['POST'])
@login_required
def delete_domain():
    domain = request.form.get('domain', '')
    domains = load_domains(session['username'])
    domains = [d for d in domains if d['domain'] != domain]
    save_domains(session['username'], domains)
    flash(f'{domain} removed.', 'success')
    return redirect(url_for('dashboard'))


if __name__ == '__main__':
    app.run(debug=True)
