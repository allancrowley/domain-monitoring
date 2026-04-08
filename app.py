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

# ---------------------------------------------------------------------------
# Locks
# One dedicated lock for users.json.
# Per-user locks for domain files — so Alice's writes never block Bob's.
# ---------------------------------------------------------------------------

_users_lock = threading.Lock()

_domain_locks: dict = {}
_domain_locks_meta = threading.Lock()   # protects the dict itself


def _get_domain_lock(username: str) -> threading.Lock:
    """Return (creating if needed) the lock dedicated to this user's domain file."""
    with _domain_locks_meta:
        if username not in _domain_locks:
            _domain_locks[username] = threading.Lock()
        return _domain_locks[username]


# ---------------------------------------------------------------------------
# Raw I/O  — no locks, never call these directly from routes
# ---------------------------------------------------------------------------

def _read_users() -> list:
    if not os.path.exists(USERS_FILE):
        return []
    with open(USERS_FILE, 'r') as f:
        return json.load(f)


def _write_users(users: list) -> None:
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f, indent=2)


def _read_domains(username: str) -> list:
    path = f'{username}_domains.json'
    if not os.path.exists(path):
        return []
    with open(path, 'r') as f:
        return json.load(f)


def _write_domains(username: str, domains: list) -> None:
    with open(f'{username}_domains.json', 'w') as f:
        json.dump(domains, f, indent=2)


# ---------------------------------------------------------------------------
# Atomic user operations
# ---------------------------------------------------------------------------

def register_user(username: str, password: str):
    """
    Atomically check uniqueness and persist new user.
    The entire load → check → append → save runs under one lock acquisition,
    so two simultaneous registrations of the same username cannot both succeed.
    Returns an error string on failure, None on success.
    """
    with _users_lock:
        users = _read_users()
        if any(u['username'] == username for u in users):
            return 'Username already taken.'
        users.append({'username': username, 'password': password})
        _write_users(users)
    return None


def verify_user(username: str, password: str) -> bool:
    """
    Thread-safe credential check.
    Lock ensures we never read a half-written file during a concurrent registration.
    """
    with _users_lock:
        users = _read_users()
        return any(
            u['username'] == username and u['password'] == password
            for u in users
        )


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

        error = register_user(username, password)
        if error:
            flash(error, 'error')
            return render_template('register.html')

        flash('Account created! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if verify_user(username, password):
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
    username = session['username']
    with _get_domain_lock(username):
        domains = _read_domains(username)
    live = sum(1 for d in domains if d.get('status') == 'Live')
    down = sum(1 for d in domains if d.get('status', '').startswith('Down'))
    return render_template(
        'dashboard.html',
        domains=domains,
        username=username,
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

    username = session['username']
    lock = _get_domain_lock(username)
    pending = {
        'domain': domain,
        'status': 'Pending',
        'ssl_expiration': 'N/A',
        'ssl_issuer': 'N/A',
        'last_checked': 'Never'
    }

    # Step 1 — atomic: check duplicate, persist as Pending
    with lock:
        domains = _read_domains(username)
        if any(d['domain'] == domain for d in domains):
            flash(f'{domain} is already in your list.', 'error')
            return redirect(url_for('dashboard'))
        domains.append(pending)
        _write_domains(username, domains)

    # Step 2 — scan outside the lock (network call, can take seconds)
    scanned = scan_domains([pending])

    # Step 3 — atomic: replace the Pending entry with real scan result
    with lock:
        domains = _read_domains(username)
        for i, d in enumerate(domains):
            if d['domain'] == domain:
                domains[i] = scanned[0]
                break
        _write_domains(username, domains)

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

    username = session['username']
    lock = _get_domain_lock(username)
    invalid_count = 0
    duplicate_count = 0
    new_entries = []

    # Step 1 — atomic: validate, deduplicate, persist all as Pending
    with lock:
        domains = _read_domains(username)
        existing = {d['domain'] for d in domains}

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
            domains.extend(new_entries)
            _write_domains(username, domains)

    # Step 2 — scan outside the lock
    if new_entries:
        scanned = scan_domains(new_entries)
        scanned_map = {d['domain']: d for d in scanned}

        # Step 3 — atomic: update each Pending entry with real scan result
        with lock:
            domains = _read_domains(username)
            for i, d in enumerate(domains):
                if d['domain'] in scanned_map:
                    domains[i] = scanned_map[d['domain']]
            _write_domains(username, domains)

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
    username = session['username']
    lock = _get_domain_lock(username)

    # Read current domains under lock, then scan outside, then write under lock
    with lock:
        domains = _read_domains(username)

    if not domains:
        flash('No domains to scan.', 'error')
        return redirect(url_for('dashboard'))

    updated = scan_domains(domains)  # network — outside lock

    with lock:
        _write_domains(username, updated)

    flash(f'Scan complete — {len(updated)} domain(s) checked.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/delete_domain', methods=['POST'])
@login_required
def delete_domain():
    domain = request.form.get('domain', '')
    username = session['username']
    lock = _get_domain_lock(username)

    # Atomic: load → filter → save
    with lock:
        domains = _read_domains(username)
        domains = [d for d in domains if d['domain'] != domain]
        _write_domains(username, domains)

    flash(f'{domain} removed.', 'success')
    return redirect(url_for('dashboard'))


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)
