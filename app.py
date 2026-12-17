from datetime import datetime, timedelta
import csv
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import time
from flask import (
    Flask,
    Response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
import qrcode
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SECRET_KEY_FILE = os.path.join(BASE_DIR, '.secret_key')
RECOVERY_KEY_FILE = os.path.join(BASE_DIR, '.recovery_key')


def _get_or_create_key(env_name, filepath, generator):
    env_key = os.environ.get(env_name, '').strip()
    if env_key:
        return env_key
    if os.path.exists(filepath):
        with open(filepath, 'r', encoding='utf-8') as f:
            stored = f.read().strip()
            if stored:
                return stored
    generated = generator()
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(generated)
    return generated


def _generate_recovery_key():
    alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    part1 = ''.join(secrets.choice(alphabet) for _ in range(4))
    part2 = ''.join(secrets.choice(alphabet) for _ in range(4))
    part3 = ''.join(secrets.choice(alphabet) for _ in range(4))
    return f"REC-{part1}-{part2}-{part3}"


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.secret_key = _get_or_create_key('SECRET_KEY', SECRET_KEY_FILE, lambda: secrets.token_hex(32))
ADMIN_RECOVERY_KEY = _get_or_create_key('ADMIN_RECOVERY_KEY', RECOVERY_KEY_FILE, _generate_recovery_key)

# File configuration (anchored to BASE_DIR so WSGI hosts like PythonAnywhere resolve reliably)
ADMIN_CRED_FILE = os.path.join(BASE_DIR, 'admin_credentials.csv')
STUDENT_CRED_FILE = os.path.join(BASE_DIR, 'student_credentials.csv')
TEACHER_CRED_FILE = os.path.join(BASE_DIR, 'teacher_credentials.csv')
ATTENDANCE_FILE = os.path.join(BASE_DIR, 'student_data.csv')
TOKEN_STATE_FILE = os.path.join(BASE_DIR, 'qr_token_state.json')
RESET_REQUESTS_FILE = os.path.join(BASE_DIR, 'password_reset_requests.json')
QR_DIR = os.path.join(BASE_DIR, 'static', 'qrs')
IP_LOG_FILE = os.path.join(BASE_DIR, 'ip_access_log.csv')

ADMIN_FIELDNAMES = ['AdminID', 'Password', 'Name', 'Department']
STUDENT_FIELDNAMES = ['StudentID', 'Password', 'Name']
TEACHER_FIELDNAMES = ['TeacherID', 'Password', 'Name', 'Subject']
ATTENDANCE_FIELDNAMES = ['StudentID', 'Name', 'Attendance', 'Date', 'Time', 'TeacherID', 'Subject']

# Network & QR configuration
EXPLICIT_BASE_URL = os.environ.get('BASE_URL', '').strip()
PORT = int(os.environ.get('PORT', '5000'))
TOKEN_TTL_SECONDS = int(os.environ.get('TOKEN_TTL_SECONDS', '180'))

# IP enforcement configuration
ALLOWED_IPS_ENV = os.environ.get('ALLOWED_CAMPUS_IPS', '')
ENFORCE_CAMPUS_ONLY = os.environ.get('ENFORCE_CAMPUS_ONLY', 'false').lower() == 'true'
TEST_MODE = os.environ.get('TEST_MODE', 'true').lower() == 'true'


def _detect_lan_ip():
    """Detect the machine's active LAN IPv4 address for mobile QR scanning."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(('8.8.8.8', 80))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith('127.'):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    return '127.0.0.1'


LAN_IP = _detect_lan_ip()
BASE_URL = EXPLICIT_BASE_URL or f"http://{LAN_IP}:{PORT}"


def _parse_allowlist(env_value):
    items = [item.strip() for item in env_value.split(',') if item.strip()]
    networks = []
    for item in items:
        try:
            if '/' in item:
                networks.append(ipaddress.ip_network(item, strict=False))
            else:
                networks.append(ipaddress.ip_network(f"{item}/32", strict=False))
        except ValueError:
            continue
    return networks


ALLOWED_NETWORKS = _parse_allowlist(ALLOWED_IPS_ENV)

print("\nQR Based Attendance - Department, Teacher & Student Portal")
print("=" * 56)
print(f"Base URL: {BASE_URL}")
print(f"LAN IP: {LAN_IP}")
print(f"Token TTL: {TOKEN_TTL_SECONDS} seconds")
print(f"IP Enforcement: {'ENABLED' if ENFORCE_CAMPUS_ONLY else 'DISABLED'}")
print(f"Test Mode: {'ENABLED' if TEST_MODE else 'DISABLED'}")
print(f"Admin Recovery Key: {ADMIN_RECOVERY_KEY}")
print("=" * 56)


# --- Password & CSV Helpers ---

def _is_hashed(value):
    return value.startswith(('scrypt:', 'pbkdf2:'))


def verify_password(stored_password, provided_password):
    """Verify either a Werkzeug-hashed password or a legacy plaintext password."""
    if not stored_password or not provided_password:
        return False
    if _is_hashed(stored_password):
        return check_password_hash(stored_password, provided_password)
    return secrets.compare_digest(stored_password, provided_password)


def hash_password(raw_password):
    return generate_password_hash(raw_password)


def _atomic_replace(temp_file, filepath):
    """Replace target file atomically with brief retries for Windows/OneDrive locks."""
    for attempt in range(5):
        try:
            os.replace(temp_file, filepath)
            return
        except PermissionError:
            if attempt < 4:
                time.sleep(0.05 * (attempt + 1))
    with open(temp_file, 'r', encoding='utf-8') as src, open(filepath, 'w', newline='', encoding='utf-8') as dst:
        dst.write(src.read())
    if os.path.exists(temp_file):
        os.remove(temp_file)


def _write_csv_atomic(filepath, fieldnames, rows):
    """Write rows to a CSV file atomically using a temporary file."""
    temp_file = filepath + '.tmp'
    with open(temp_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    _atomic_replace(temp_file, filepath)


def initialize_csv_files():
    """Initialize CSV files with correct headers and default accounts if missing."""
    files_config = [
        (ADMIN_CRED_FILE, ADMIN_FIELDNAMES),
        (STUDENT_CRED_FILE, STUDENT_FIELDNAMES),
        (TEACHER_CRED_FILE, TEACHER_FIELDNAMES),
        (ATTENDANCE_FILE, ATTENDANCE_FIELDNAMES),
    ]

    for filename, headers in files_config:
        if not os.path.exists(filename):
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(headers)
                if filename == ADMIN_CRED_FILE:
                    writer.writerow(['dept_admin', hash_password('admin123'), 'Department Head', 'Computer Science'])
                elif filename == STUDENT_CRED_FILE:
                    writer.writerow(['student101', hash_password('pass101'), 'Sample Student'])
                elif filename == TEACHER_CRED_FILE:
                    writer.writerow(['teacher123', hash_password('password123'), 'Default Teacher', 'General'])


def load_admins():
    """Load department admin accounts from CSV."""
    if not os.path.exists(ADMIN_CRED_FILE):
        return []
    with open(ADMIN_CRED_FILE, 'r', newline='', encoding='utf-8') as f:
        return [
            {
                'AdminID': (row.get('AdminID') or '').strip(),
                'Password': row.get('Password') or '',
                'Name': (row.get('Name') or '').strip() or 'Department Admin',
                'Department': (row.get('Department') or '').strip() or 'Department',
            }
            for row in csv.DictReader(f)
            if (row.get('AdminID') or '').strip()
        ]


def save_admins(admins):
    _write_csv_atomic(ADMIN_CRED_FILE, ADMIN_FIELDNAMES, admins)


def load_students():
    """Load registered students from the credentials CSV."""
    if not os.path.exists(STUDENT_CRED_FILE):
        return []
    with open(STUDENT_CRED_FILE, 'r', newline='', encoding='utf-8') as f:
        return [
            {
                'StudentID': (row.get('StudentID') or '').strip(),
                'Password': row.get('Password') or '',
                'Name': (row.get('Name') or '').strip(),
            }
            for row in csv.DictReader(f)
            if (row.get('StudentID') or '').strip()
        ]


def save_students(students):
    """Persist registered students to the credentials CSV atomically."""
    _write_csv_atomic(STUDENT_CRED_FILE, STUDENT_FIELDNAMES, students)


def load_teachers():
    """Load registered teachers, normalizing legacy 2-column rows."""
    if not os.path.exists(TEACHER_CRED_FILE):
        return []
    with open(TEACHER_CRED_FILE, 'r', newline='', encoding='utf-8') as f:
        teachers = []
        for row in csv.DictReader(f):
            tid = (row.get('TeacherID') or '').strip()
            if not tid:
                continue
            teachers.append({
                'TeacherID': tid,
                'Password': row.get('Password') or '',
                'Name': (row.get('Name') or '').strip() or tid,
                'Subject': (row.get('Subject') or '').strip() or 'General',
            })
        return teachers


def save_teachers(teachers):
    """Persist registered teachers atomically with 4 columns."""
    _write_csv_atomic(TEACHER_CRED_FILE, TEACHER_FIELDNAMES, teachers)


def get_teacher_by_id(teacher_id):
    return next((t for t in load_teachers() if t['TeacherID'] == teacher_id), None)


def id_exists_anywhere(user_id):
    """Ensure AdminID, TeacherID, and StudentID stay globally unique for unified login."""
    if any(a['AdminID'] == user_id for a in load_admins()):
        return 'admin'
    if any(t['TeacherID'] == user_id for t in load_teachers()):
        return 'teacher'
    if any(s['StudentID'] == user_id for s in load_students()):
        return 'student'
    return None


def authenticate_admin(admin_id, password):
    """Authenticate department admin credentials."""
    admins = load_admins()
    for admin in admins:
        if admin['AdminID'] == admin_id and verify_password(admin['Password'], password):
            if not _is_hashed(admin['Password']):
                admin['Password'] = hash_password(password)
                save_admins(admins)
            return admin
    return None


def authenticate_student(student_id, password):
    """Authenticate student credentials and upgrade legacy plaintext passwords."""
    students = load_students()
    for student in students:
        if student['StudentID'] == student_id and verify_password(student['Password'], password):
            if not _is_hashed(student['Password']):
                student['Password'] = hash_password(password)
                save_students(students)
            return student
    return None


def authenticate_teacher(teacher_id, password):
    """Authenticate teacher credentials and upgrade legacy plaintext passwords."""
    teachers = load_teachers()
    for teacher in teachers:
        if teacher['TeacherID'] == teacher_id and verify_password(teacher['Password'], password):
            if not _is_hashed(teacher['Password']):
                teacher['Password'] = hash_password(password)
                save_teachers(teachers)
            return teacher
    return None


def load_attendance_records():
    """Load all attendance rows, defaulting legacy rows without TeacherID/Subject."""
    if not os.path.exists(ATTENDANCE_FILE):
        return []
    with open(ATTENDANCE_FILE, 'r', newline='', encoding='utf-8') as f:
        return [
            {
                'StudentID': (row.get('StudentID') or '').strip(),
                'Name': (row.get('Name') or '').strip(),
                'Attendance': (row.get('Attendance') or '').strip(),
                'Date': (row.get('Date') or '').strip(),
                'Time': (row.get('Time') or '').strip(),
                'TeacherID': (row.get('TeacherID') or '').strip() or 'teacher123',
                'Subject': (row.get('Subject') or '').strip() or 'General',
            }
            for row in csv.DictReader(f)
            if (row.get('StudentID') or '').strip()
        ]


def save_attendance_records(rows):
    """Persist attendance rows atomically."""
    _write_csv_atomic(ATTENDANCE_FILE, ATTENDANCE_FIELDNAMES, rows)


def update_attendance_student_name(student_id, new_name):
    """Sync updated student name into existing attendance log rows."""
    rows = load_attendance_records()
    changed = False
    for row in rows:
        if row['StudentID'] == student_id and row['Name'] != new_name:
            row['Name'] = new_name
            changed = True
    if changed:
        save_attendance_records(rows)


def _clear_auth_session():
    """Clear active role session keys while keeping QR scan token if present."""
    for key in (
        'role', 'admin_id', 'admin_name', 'department',
        'teacher_id', 'teacher_name', 'teacher_subject', 'active_qr_subject',
        'student_id', 'student_name',
    ):
        session.pop(key, None)


def _current_role():
    role = session.get('role')
    if role == 'admin' and session.get('admin_id'):
        return 'admin'
    if role == 'teacher' and session.get('teacher_id'):
        return 'teacher'
    if role == 'student' and session.get('student_id'):
        return 'student'
    return None


def _redirect_for_role(role):
    if role == 'admin':
        return redirect(url_for('department_dashboard'))
    if role == 'teacher':
        return redirect(url_for('teacher_dashboard'))
    if role == 'student':
        return redirect(url_for('student_dashboard'))
    return redirect(url_for('home'))


# --- IP Enforcement & Logging ---

def get_client_ip():
    """Get client IP, respecting X-Forwarded-For headers from proxies."""
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        return xff.split(',')[0].strip()
    return request.remote_addr or ''


def is_ip_allowed(ip_str):
    """Check if IP is allowed based on configuration."""
    if TEST_MODE or not ENFORCE_CAMPUS_ONLY:
        return True
    if not ALLOWED_NETWORKS:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in ALLOWED_NETWORKS)


def log_ip_attempt(route_name, student_id, allowed):
    """Log IP access attempts for security monitoring."""
    ua = request.headers.get('User-Agent', '')
    ip = get_client_ip()
    ts = datetime.now().isoformat(timespec='seconds')
    is_new_file = not os.path.exists(IP_LOG_FILE)

    with open(IP_LOG_FILE, 'a', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        if is_new_file:
            writer.writerow(['timestamp', 'route', 'student_id', 'ip', 'user_agent', 'allowed'])
        writer.writerow([ts, route_name, student_id or '', ip, ua, 'yes' if allowed else 'no'])


# --- Multi-Teacher Dynamic QR Token Helpers ---

def _qr_image_path_for_teacher(teacher_id):
    safe_id = re.sub(r'[^A-Za-z0-9_-]', '_', teacher_id or 'default')
    return os.path.join(QR_DIR, f"qr_{safe_id}.png")


def load_token_store():
    """Load per-token dictionary, pruning expired tokens."""
    if not os.path.exists(TOKEN_STATE_FILE):
        return {}
    try:
        with open(TOKEN_STATE_FILE, 'r', encoding='utf-8') as f:
            raw = json.load(f)
    except (json.JSONDecodeError, IOError):
        return {}

    tokens = raw.get('tokens', {}) if isinstance(raw, dict) else {}
    now = datetime.now()
    active = {}
    for tok, info in tokens.items():
        if not isinstance(info, dict):
            continue
        try:
            if datetime.fromisoformat(info.get('expires_at', '')) > now:
                active[tok] = info
        except ValueError:
            continue
    return active


def _write_json_atomic(filepath, payload):
    """Write a JSON payload atomically using a temporary file."""
    temp_file = filepath + '.tmp'
    with open(temp_file, 'w', encoding='utf-8') as f:
        json.dump(payload, f, indent=2)
    _atomic_replace(temp_file, filepath)


def save_token_store(tokens):
    """Save active QR tokens atomically."""
    _write_json_atomic(TOKEN_STATE_FILE, {'tokens': tokens})


def load_reset_requests():
    """Load pending password reset requests."""
    if not os.path.exists(RESET_REQUESTS_FILE):
        return []
    try:
        with open(RESET_REQUESTS_FILE, 'r', encoding='utf-8') as f:
            raw = json.load(f)
    except (json.JSONDecodeError, IOError):
        return []
    reqs = raw.get('requests', []) if isinstance(raw, dict) else []
    return [r for r in reqs if isinstance(r, dict) and r.get('req_id') and r.get('user_id')]


def save_reset_requests(requests_list):
    """Save pending password reset requests atomically."""
    _write_json_atomic(RESET_REQUESTS_FILE, {'requests': requests_list})


def _find_non_admin_user(user_id):
    """Return ('teacher'|'student', record) for forgot-password verification."""
    teacher = get_teacher_by_id(user_id)
    if teacher:
        return 'teacher', teacher
    student = next((s for s in load_students() if s['StudentID'] == user_id), None)
    if student:
        return 'student', student
    return None, None


def _update_user_password(role, user_id, new_password_hash):
    """Update a user's stored password hash for the given role."""
    if role == 'admin':
        admins = load_admins()
        for admin in admins:
            if admin['AdminID'] == user_id:
                admin['Password'] = new_password_hash
                save_admins(admins)
                return True
    elif role == 'teacher':
        teachers = load_teachers()
        for teacher in teachers:
            if teacher['TeacherID'] == user_id:
                teacher['Password'] = new_password_hash
                save_teachers(teachers)
                return True
    elif role == 'student':
        students = load_students()
        for student in students:
            if student['StudentID'] == user_id:
                student['Password'] = new_password_hash
                save_students(students)
                return True
    return False


def _get_current_user_record(role):
    """Return (user_id, stored_password_hash, display_name) for the signed-in role."""
    if role == 'admin':
        uid = session.get('admin_id', '')
        rec = next((a for a in load_admins() if a['AdminID'] == uid), None)
        return (uid, rec['Password'], rec['Name']) if rec else (uid, None, '')
    if role == 'teacher':
        uid = session.get('teacher_id', '')
        rec = get_teacher_by_id(uid)
        return (uid, rec['Password'], rec['Name']) if rec else (uid, None, '')
    if role == 'student':
        uid = session.get('student_id', '')
        rec = next((s for s in load_students() if s['StudentID'] == uid), None)
        return (uid, rec['Password'], rec['Name']) if rec else (uid, None, '')
    return ('', None, '')


def get_or_create_teacher_token(teacher_id, teacher_name, subject, force_new=False):
    """Get active QR token for (teacher_id, subject), or create a fresh one."""
    tokens = load_token_store()
    now = datetime.now()

    if not force_new:
        for tok, info in tokens.items():
            if info.get('teacher_id') == teacher_id and info.get('subject') == subject:
                expires_at = datetime.fromisoformat(info['expires_at'])
                remaining = int((expires_at - now).total_seconds())
                if remaining > 0:
                    return tok, remaining

    tokens = {
        tok: info for tok, info in tokens.items()
        if info.get('teacher_id') != teacher_id
    }

    new_token = secrets.token_urlsafe(16)
    expires_at = now + timedelta(seconds=TOKEN_TTL_SECONDS)
    tokens[new_token] = {
        'teacher_id': teacher_id,
        'teacher_name': teacher_name,
        'subject': subject,
        'expires_at': expires_at.isoformat(),
    }
    save_token_store(tokens)
    print(f"New QR token [{teacher_id} / {subject}]: {new_token}")
    return new_token, TOKEN_TTL_SECONDS


def get_effective_base_url():
    """Choose explicit BASE_URL, or request host if non-local, else live LAN IP URL."""
    if EXPLICIT_BASE_URL:
        return EXPLICIT_BASE_URL.rstrip('/')
    host = request.host
    if host and not host.startswith(('localhost', '127.0.0.1')):
        proto = request.headers.get('X-Forwarded-Proto', request.scheme)
        return f"{proto}://{host}"
    return f"http://{_detect_lan_ip()}:{PORT}"


def make_qr_for_teacher(token, teacher_id):
    """Generate QR code PNG for a specific teacher's token."""
    qr_url = f"{get_effective_base_url()}/student-login?token={token}"
    img = qrcode.make(qr_url)
    os.makedirs(QR_DIR, exist_ok=True)
    img_path = _qr_image_path_for_teacher(teacher_id)
    img.save(img_path)
    return qr_url, img_path


def validate_token_info(token):
    """Return token metadata dict if valid and unexpired, else None."""
    if not token:
        return None
    tokens = load_token_store()
    for tok, info in tokens.items():
        if secrets.compare_digest(tok, token):
            return info
    return None


def validate_token(token):
    return validate_token_info(token) is not None


# Initialize files on startup
initialize_csv_files()


# --- Routes ---

@app.route('/', methods=['GET', 'POST'])
def home():
    error = None
    if request.method == 'POST':
        user_id = (request.form.get('user-id') or '').strip()
        password = request.form.get('password') or ''

        admin = authenticate_admin(user_id, password)
        if admin:
            _clear_auth_session()
            session['role'] = 'admin'
            session['admin_id'] = admin['AdminID']
            session['admin_name'] = admin['Name']
            session['department'] = admin['Department']
            return redirect(url_for('department_dashboard'))

        teacher = authenticate_teacher(user_id, password)
        if teacher:
            _clear_auth_session()
            session['role'] = 'teacher'
            session['teacher_id'] = teacher['TeacherID']
            session['teacher_name'] = teacher['Name']
            session['teacher_subject'] = teacher['Subject']
            return redirect(url_for('teacher_dashboard'))

        student = authenticate_student(user_id, password)
        if student:
            _clear_auth_session()
            session['role'] = 'student'
            session['student_id'] = student['StudentID']
            session['student_name'] = student['Name']
            validated_token = session.get('qr_validated_token')
            if session.get('qr_token_validated') and validate_token(validated_token):
                return redirect(url_for('mark_attendance'))
            return redirect(url_for('student_dashboard'))

        error = 'Invalid Enrollment / User ID or Password.'

    return render_template('index.html', error=error)


@app.route('/department-dashboard')
def department_dashboard():
    role = _current_role()
    if role != 'admin':
        return _redirect_for_role(role)

    today = datetime.now().strftime('%Y-%m-%d')
    teachers = load_teachers()
    students = load_students()
    records = load_attendance_records()
    present_today = {
        (r['StudentID'], r['TeacherID'], r['Subject'])
        for r in records
        if r['Date'] == today and r['Attendance'] == 'Present'
    }

    stats = {
        'total_teachers': len(teachers),
        'total_students': len(students),
        'present_today': len(present_today),
        'total_records': len(records),
        'today_date': today,
        'lan_url': f"http://{_detect_lan_ip()}:{PORT}",
    }
    feedback = session.pop('dept_feedback', None)
    reset_requests = load_reset_requests()
    return render_template(
        'department_dashboard.html',
        stats=stats,
        admin_name=session.get('admin_name', 'Department Admin'),
        department=session.get('department', 'Department'),
        teachers=teachers,
        reset_requests=reset_requests,
        recovery_key=ADMIN_RECOVERY_KEY,
        feedback=feedback,
    )


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Self-service password reset request (Student/Teacher) and Admin key recovery."""
    mode = (request.values.get('mode') or 'request').strip()
    if mode not in ('request', 'admin'):
        mode = 'request'

    error = None
    success = None

    if request.method == 'POST':
        new_pw = request.form.get('new_password') or ''
        confirm_pw = request.form.get('confirm_password') or ''

        if len(new_pw.strip()) < 4:
            error = 'New password must be at least 4 characters long.'
        elif new_pw != confirm_pw:
            error = 'New password and confirm password do not match.'
        elif mode == 'admin':
            admin_id = (request.form.get('admin_id') or '').strip()
            rec_key = (request.form.get('recovery_key') or '').strip().upper()
            admins = load_admins()
            admin = next((a for a in admins if a['AdminID'] == admin_id), None)
            if not admin or not rec_key or not secrets.compare_digest(rec_key, ADMIN_RECOVERY_KEY.upper()):
                error = 'Invalid Admin ID or Department Recovery Key.'
            else:
                _update_user_password('admin', admin['AdminID'], hash_password(new_pw))
                _clear_auth_session()
                success = f'Password updated for Department Admin "{admin["AdminID"]}". You can now sign in with your new password.'
        else:
            user_id = (request.form.get('user_id') or '').strip()
            full_name = (request.form.get('full_name') or '').strip()
            if not user_id or not full_name:
                error = 'User / Enrollment ID and Registered Full Name are required.'
            elif any(a['AdminID'] == user_id for a in load_admins()):
                error = 'Department Admin accounts must use the Admin Recovery tab with your Recovery Key.'
            else:
                target_role, record = _find_non_admin_user(user_id)
                stored_norm = ' '.join((record.get('Name') or '').lower().split()) if record else ''
                entered_norm = ' '.join(full_name.lower().split())
                if not target_role or stored_norm != entered_norm:
                    error = 'No matching Student or Teacher account found for that ID and Full Name.'
                else:
                    _update_user_password(target_role, user_id, hash_password(new_pw))
                    remaining = [
                        r for r in load_reset_requests()
                        if not (r.get('role') == target_role and r.get('user_id') == user_id)
                    ]
                    save_reset_requests(remaining)
                    _clear_auth_session()
                    success = (
                        f'Password changed immediately for {record["Name"]} ({user_id}). '
                        'You can now sign in with your new password!'
                    )

    return render_template('forgot_password.html', mode=mode, error=error, success=success)


@app.route('/change-password', methods=['GET', 'POST'])
def change_password():
    """Logged-in self-service password change for Admin, Teacher, and Student."""
    role = _current_role()
    if not role:
        return redirect(url_for('home'))

    user_id, stored_pw, display_name = _get_current_user_record(role)
    if not stored_pw:
        session.clear()
        return redirect(url_for('home'))

    dashboard_endpoint = {
        'admin': 'department_dashboard',
        'teacher': 'teacher_dashboard',
        'student': 'student_dashboard',
    }[role]

    error = None
    success = None
    if request.method == 'POST':
        current_pw = request.form.get('current_password') or ''
        new_pw = request.form.get('new_password') or ''
        confirm_pw = request.form.get('confirm_password') or ''

        if not verify_password(stored_pw, current_pw):
            error = 'Current password is incorrect.'
        elif len(new_pw.strip()) < 4:
            error = 'New password must be at least 4 characters long.'
        elif new_pw != confirm_pw:
            error = 'New password and confirm password do not match.'
        else:
            _update_user_password(role, user_id, hash_password(new_pw))
            success = 'Your password has been updated successfully!'

    return render_template(
        'change_password.html',
        role=role,
        user_id=user_id,
        display_name=display_name,
        dashboard_url=url_for(dashboard_endpoint),
        error=error,
        success=success,
    )


@app.route('/password-reset-action', methods=['POST'])
def password_reset_action():
    """Department Admin only: approve or dismiss a pending password reset request."""
    role = _current_role()
    if role != 'admin':
        return _redirect_for_role(role)

    req_id = (request.form.get('req_id') or '').strip()
    action = (request.form.get('action') or '').strip()
    reqs = load_reset_requests()
    target = next((r for r in reqs if r.get('req_id') == req_id), None)

    if not target:
        session['dept_feedback'] = {'status': 'error', 'message': 'Reset request was not found or already handled.'}
        return redirect(url_for('department_dashboard'))

    remaining = [r for r in reqs if r.get('req_id') != req_id]
    if action == 'approve':
        updated = _update_user_password(target['role'], target['user_id'], target['new_password_hash'])
        save_reset_requests(remaining)
        if updated:
            session['dept_feedback'] = {
                'status': 'success',
                'message': f'Approved password reset for {target["name"]} ({target["user_id"]}). They can now sign in with their new password.',
            }
        else:
            session['dept_feedback'] = {
                'status': 'error',
                'message': f'Account {target["user_id"]} no longer exists; request cleared.',
            }
    elif action == 'dismiss':
        save_reset_requests(remaining)
        session['dept_feedback'] = {
            'status': 'success',
            'message': f'Dismissed password reset request for {target["user_id"]}.',
        }
    else:
        session['dept_feedback'] = {'status': 'error', 'message': 'Invalid password reset action.'}

    return redirect(url_for('department_dashboard'))


@app.route('/scan-qr')
def scan_qr():
    return render_template('scan_qr.html')


@app.route('/student-login', methods=['GET', 'POST'])
def student_login():
    error = None
    token_info = None

    if request.method == 'GET':
        token = request.args.get('token')
        if token:
            info = validate_token_info(token)
            if info:
                session['qr_token_validated'] = True
                session['qr_validated_token'] = token
                token_info = info
            else:
                session.pop('qr_token_validated', None)
                session.pop('qr_validated_token', None)
                error = 'Invalid or expired QR code. Please scan the latest QR code from your teacher.'

    if request.method == 'POST':
        student_id = (request.form.get('student-id') or '').strip()
        password = request.form.get('password') or ''

        validated_token = session.get('qr_validated_token')
        info = validate_token_info(validated_token) if session.get('qr_token_validated') else None
        if not info:
            session.pop('qr_token_validated', None)
            session.pop('qr_validated_token', None)
            error = 'QR code missing or expired. Please scan the latest QR code first.'
            return render_template(
                'student_login.html',
                error=error,
                is_qr_login=False,
                qr_validated=False,
                token_info=None,
            )

        student = authenticate_student(student_id, password)
        if student:
            _clear_auth_session()
            session['role'] = 'student'
            session['student_id'] = student['StudentID']
            session['student_name'] = student['Name']
            return redirect(url_for('mark_attendance'))

        error = 'Invalid Student ID or Password.'
        token_info = info

    is_qr_login = bool(request.args.get('token'))
    if not token_info and session.get('qr_token_validated'):
        token_info = validate_token_info(session.get('qr_validated_token'))
    qr_validated = token_info is not None

    return render_template(
        'student_login.html',
        error=error,
        is_qr_login=is_qr_login,
        qr_validated=qr_validated,
        token_info=token_info,
    )


@app.route('/teacher-login', methods=['GET', 'POST'])
def teacher_login():
    error = None
    if request.method == 'POST':
        teacher_id = (request.form.get('teacher-id') or '').strip()
        password = request.form.get('password') or ''
        teacher = authenticate_teacher(teacher_id, password)
        if teacher:
            _clear_auth_session()
            session['role'] = 'teacher'
            session['teacher_id'] = teacher['TeacherID']
            session['teacher_name'] = teacher['Name']
            session['teacher_subject'] = teacher['Subject']
            return redirect(url_for('teacher_dashboard'))
        error = 'Invalid Teacher ID or Password.'

    return render_template('teacher_login.html', error=error)


@app.route('/teacher-dashboard')
def teacher_dashboard():
    role = _current_role()
    if role != 'teacher':
        return _redirect_for_role(role)

    teacher_id = session['teacher_id']
    teacher = get_teacher_by_id(teacher_id) or {
        'TeacherID': teacher_id,
        'Name': session.get('teacher_name', teacher_id),
        'Subject': session.get('teacher_subject', 'General'),
    }
    session['teacher_name'] = teacher['Name']
    session['teacher_subject'] = teacher['Subject']

    today = datetime.now().strftime('%Y-%m-%d')
    records = load_attendance_records()
    my_records = [r for r in records if r['TeacherID'] == teacher_id]
    my_present_today = {
        (r['StudentID'], r['Subject'])
        for r in my_records
        if r['Date'] == today and r['Attendance'] == 'Present'
    }

    stats = {
        'present_today': len(my_present_today),
        'my_total_records': len(my_records),
        'today_date': today,
        'lan_url': f"http://{_detect_lan_ip()}:{PORT}",
    }
    return render_template('teacher_dashboard.html', stats=stats, teacher=teacher)


@app.route('/view-qrs', methods=['GET', 'POST'])
def view_qrs():
    role = _current_role()
    if role != 'teacher':
        return _redirect_for_role(role)

    teacher_id = session['teacher_id']
    teacher = get_teacher_by_id(teacher_id) or {
        'TeacherID': teacher_id,
        'Name': session.get('teacher_name', teacher_id),
        'Subject': session.get('teacher_subject', 'General'),
    }

    if request.method == 'POST':
        chosen_subject = (request.form.get('subject') or '').strip() or teacher['Subject']
        session['active_qr_subject'] = chosen_subject
        force_new = request.form.get('force_new') == '1'
        token, _ = get_or_create_teacher_token(
            teacher_id, teacher['Name'], chosen_subject, force_new=force_new
        )
        make_qr_for_teacher(token, teacher_id)
        return redirect(url_for('view_qrs'))

    arg_subject = (request.args.get('subject') or '').strip()
    if arg_subject:
        session['active_qr_subject'] = arg_subject
    subject = session.get('active_qr_subject') or teacher['Subject']

    token, remaining_seconds = get_or_create_teacher_token(teacher_id, teacher['Name'], subject)
    qr_url, _ = make_qr_for_teacher(token, teacher_id)
    qr_image_url = f"/qr-image?v={int(time.time())}"

    return render_template(
        'view_qr.html',
        qr_image=qr_image_url,
        qr_url=qr_url,
        token=token,
        remaining_seconds=remaining_seconds,
        ttl_seconds=TOKEN_TTL_SECONDS,
        teacher=teacher,
        subject=subject,
    )


@app.route('/qr-image')
def qr_image():
    """Serve the logged-in teacher's current QR code image."""
    if _current_role() != 'teacher':
        return "Unauthorized", 401
    img_path = _qr_image_path_for_teacher(session['teacher_id'])
    if os.path.exists(img_path):
        return send_file(img_path, mimetype='image/png')
    return "QR code not generated", 404


@app.route('/refresh-qr')
def refresh_qr():
    """Manually refresh QR code for the current teacher and subject."""
    role = _current_role()
    if role != 'teacher':
        return _redirect_for_role(role)

    teacher_id = session['teacher_id']
    teacher = get_teacher_by_id(teacher_id) or {
        'TeacherID': teacher_id,
        'Name': session.get('teacher_name', teacher_id),
        'Subject': session.get('teacher_subject', 'General'),
    }
    subject = session.get('active_qr_subject') or teacher['Subject']
    token, _ = get_or_create_teacher_token(teacher_id, teacher['Name'], subject, force_new=True)
    make_qr_for_teacher(token, teacher_id)
    return redirect(url_for('view_qrs'))


@app.route('/mark-attendance', methods=['GET', 'POST'])
def mark_attendance():
    role = _current_role()
    if role != 'student':
        return redirect(url_for('student_login'))

    validated_token = session.get('qr_validated_token')
    token_info = validate_token_info(validated_token) if session.get('qr_token_validated') else None
    if not token_info:
        session.pop('qr_token_validated', None)
        session.pop('qr_validated_token', None)
        return redirect(url_for('student_login'))

    qr_teacher_id = token_info.get('teacher_id', 'teacher123')
    qr_teacher_name = token_info.get('teacher_name', qr_teacher_id)
    qr_subject = token_info.get('subject', 'General')

    client_ip = get_client_ip()
    allowed = is_ip_allowed(client_ip)
    log_ip_attempt('mark-attendance', session.get('student_id'), allowed)

    if ENFORCE_CAMPUS_ONLY and not allowed:
        error_msg = f'Attendance can only be marked from campus network. Your IP: {client_ip}'
        return render_template(
            'mark_attendance.html',
            name=session.get('student_name'),
            date=datetime.now().strftime('%Y-%m-%d'),
            teacher_name=qr_teacher_name,
            subject=qr_subject,
            error=error_msg,
        ), 403

    error = None
    current_date = datetime.now().strftime('%Y-%m-%d')
    current_time = datetime.now().strftime('%H:%M:%S')
    student_id = session['student_id']
    name = session.get('student_name', '')

    records = load_attendance_records()
    already_marked = any(
        row['StudentID'] == student_id
        and row['Date'] == current_date
        and row['TeacherID'] == qr_teacher_id
        and row['Subject'] == qr_subject
        for row in records
    )

    if request.method == 'POST':
        if not already_marked:
            records.append({
                'StudentID': student_id,
                'Name': name,
                'Attendance': 'Present',
                'Date': current_date,
                'Time': current_time,
                'TeacherID': qr_teacher_id,
                'Subject': qr_subject,
            })
            save_attendance_records(records)

            session.pop('qr_token_validated', None)
            session.pop('qr_validated_token', None)
            session['last_checkin_date'] = current_date
            session['last_checkin_time'] = current_time
            session['last_checkin_subject'] = qr_subject
            session['last_checkin_teacher'] = qr_teacher_name
            return redirect(url_for('attendance_success'))
        error = f'Attendance already marked today for {qr_subject} ({qr_teacher_name}).'
    elif already_marked:
        error = f'Your attendance for {qr_subject} ({qr_teacher_name}) is already marked for today.'

    return render_template(
        'mark_attendance.html',
        name=name,
        date=current_date,
        teacher_name=qr_teacher_name,
        subject=qr_subject,
        error=error,
        already_marked=already_marked,
    )


@app.route('/attendance-success')
def attendance_success():
    return render_template(
        'attendance_success.html',
        name=session.get('student_name'),
        date=session.get('last_checkin_date') or datetime.now().strftime('%Y-%m-%d'),
        time=session.get('last_checkin_time') or datetime.now().strftime('%H:%M:%S'),
        subject=session.get('last_checkin_subject') or 'General',
        teacher_name=session.get('last_checkin_teacher') or '',
    )


@app.route('/student-details')
def student_details():
    role = _current_role()
    if role not in ('admin', 'teacher'):
        return _redirect_for_role(role)

    all_records = load_attendance_records()
    today = datetime.now().strftime('%Y-%m-%d')
    registered_students = load_students()
    teachers = load_teachers()
    teachers_map = {t['TeacherID']: t['Name'] for t in teachers}
    feedback = session.pop('attendance_mgmt_feedback', None)

    if role == 'admin':
        records = all_records
        teacher = {'TeacherID': '', 'Name': session.get('admin_name', 'Department Admin'), 'Subject': 'All Subjects'}
    else:
        teacher_id = session['teacher_id']
        teacher = get_teacher_by_id(teacher_id) or {
            'TeacherID': teacher_id,
            'Name': session.get('teacher_name', teacher_id),
            'Subject': session.get('teacher_subject', 'General'),
        }
        records = [r for r in all_records if r['TeacherID'] == teacher_id]

    return render_template(
        'student_details.html',
        role=role,
        students=records,
        today_date=today,
        registered_students=registered_students,
        teachers=teachers,
        teachers_map=teachers_map,
        teacher=teacher,
        feedback=feedback,
    )


@app.route('/attendance-action', methods=['POST'])
def attendance_action():
    """Allow teacher (for own classes) or admin (for any class) to mark or delete logs."""
    role = _current_role()
    if role not in ('admin', 'teacher'):
        return _redirect_for_role(role)

    action = request.form.get('action')
    records = load_attendance_records()

    if role == 'teacher':
        target_teacher_id = session['teacher_id']
        teacher = get_teacher_by_id(target_teacher_id) or {'Subject': session.get('teacher_subject', 'General')}
        default_subject = teacher['Subject']
    else:
        target_teacher_id = (request.form.get('teacher_id') or '').strip() or 'dept_admin'
        t_obj = get_teacher_by_id(target_teacher_id)
        default_subject = t_obj['Subject'] if t_obj else 'General'

    if action == 'manual_mark':
        student_id = (request.form.get('student_id') or '').strip()
        status = request.form.get('status') or 'Present'
        date_str = (request.form.get('date') or datetime.now().strftime('%Y-%m-%d')).strip()
        subject = (request.form.get('subject') or '').strip() or default_subject
        if status not in ('Present', 'Absent'):
            status = 'Present'

        student = next((s for s in load_students() if s['StudentID'] == student_id), None)
        if not student:
            session['attendance_mgmt_feedback'] = {
                'status': 'error',
                'message': f'Student ID "{student_id}" not found in roster.',
            }
            return redirect(url_for('student_details'))

        existing = next(
            (
                r for r in records
                if r['StudentID'] == student_id
                and r['Date'] == date_str
                and r['TeacherID'] == target_teacher_id
                and r['Subject'] == subject
            ),
            None,
        )
        now_time = datetime.now().strftime('%H:%M:%S')
        if existing:
            existing['Attendance'] = status
            existing['Name'] = student['Name']
            existing['Time'] = now_time
            msg = f"Updated {student['Name']} ({subject}) on {date_str} to {status}."
        else:
            records.append({
                'StudentID': student_id,
                'Name': student['Name'],
                'Attendance': status,
                'Date': date_str,
                'Time': now_time,
                'TeacherID': target_teacher_id,
                'Subject': subject,
            })
            msg = f"Marked {student['Name']} ({subject}) as {status} on {date_str}."

        save_attendance_records(records)
        session['attendance_mgmt_feedback'] = {'status': 'success', 'message': msg}
        return redirect(url_for('student_details'))

    if action == 'delete_row':
        student_id = (request.form.get('student_id') or '').strip()
        date_str = (request.form.get('date') or '').strip()
        time_str = (request.form.get('time') or '').strip()
        row_teacher_id = (request.form.get('teacher_id') or '').strip()
        subject = (request.form.get('subject') or '').strip()

        if role == 'teacher' and row_teacher_id != session['teacher_id']:
            session['attendance_mgmt_feedback'] = {
                'status': 'error',
                'message': 'You can only delete attendance entries from your own classes.',
            }
            return redirect(url_for('student_details'))

        remaining = [
            r for r in records
            if not (
                r['StudentID'] == student_id
                and r['Date'] == date_str
                and r['Time'] == time_str
                and r['TeacherID'] == row_teacher_id
                and r['Subject'] == subject
            )
        ]
        if len(remaining) < len(records):
            save_attendance_records(remaining)
            session['attendance_mgmt_feedback'] = {
                'status': 'success',
                'message': f'Removed attendance entry for {student_id} ({subject}, {date_str}).',
            }
        else:
            session['attendance_mgmt_feedback'] = {
                'status': 'error',
                'message': 'Matching attendance record not found.',
            }
        return redirect(url_for('student_details'))

    return redirect(url_for('student_details'))


@app.route('/export-attendance')
def export_attendance():
    """Download attendance logs as CSV (admin: all department, teacher: own classes only)."""
    role = _current_role()
    if role not in ('admin', 'teacher'):
        return _redirect_for_role(role)

    all_records = load_attendance_records()
    if role == 'admin':
        records = all_records
        suffix = 'department'
    else:
        tid = session['teacher_id']
        records = [r for r in all_records if r['TeacherID'] == tid]
        suffix = tid

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=ATTENDANCE_FIELDNAMES)
    writer.writeheader()
    writer.writerows(records)

    filename = f"attendance_report_{suffix}_{datetime.now().strftime('%Y-%m-%d')}.csv"
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename={filename}'},
    )


def _handle_student_action(action, form):
    """Process add, update, or delete student requests and return (status, message)."""
    students = load_students()
    student_id = (form.get('student_id') or '').strip()

    if action == 'add':
        name = (form.get('name') or '').strip()
        password = (form.get('password') or '').strip()
        if not student_id or not name or not password:
            return 'error', 'Student ID, Name, and Password are all required.'
        existing_role = id_exists_anywhere(student_id)
        if existing_role in ('admin', 'teacher'):
            return 'error', f'ID "{student_id}" belongs to a staff account. Use a unique student ID.'
        if existing_role == 'student':
            return 'error', f'Student ID "{student_id}" already exists.'
        students.append({
            'StudentID': student_id,
            'Password': hash_password(password),
            'Name': name,
        })
        save_students(students)
        return 'success', f'Added student {name} ({student_id}).'

    if action == 'update':
        name = (form.get('name') or '').strip()
        password = (form.get('password') or '').strip()
        if not student_id or not name:
            return 'error', 'Student ID and updated Name are required.'
        for student in students:
            if student['StudentID'] == student_id:
                student['Name'] = name
                if password:
                    student['Password'] = hash_password(password)
                save_students(students)
                update_attendance_student_name(student_id, name)
                return 'success', f'Updated student {student_id} to "{name}".'
        return 'error', f'Student ID "{student_id}" was not found.'

    if action == 'delete':
        remaining = [s for s in students if s['StudentID'] != student_id]
        if len(remaining) == len(students):
            return 'error', f'Student ID "{student_id}" was not found.'
        save_students(remaining)
        return 'success', f'Removed student "{student_id}" from roster.'

    return 'error', 'Unknown action.'


@app.route('/manage-students', methods=['GET', 'POST'])
def manage_students():
    """Department Admin only: manage all student accounts."""
    role = _current_role()
    if role != 'admin':
        return _redirect_for_role(role)

    if request.method == 'POST':
        status, message = _handle_student_action(request.form.get('action'), request.form)
        session['student_mgmt_feedback'] = {'status': status, 'message': message}
        return redirect(url_for('manage_students'))

    feedback = session.pop('student_mgmt_feedback', None)
    students = load_students()
    return render_template('manage_students.html', students=students, feedback=feedback)


def _handle_teacher_action(action, form):
    """Process add, update, or delete teacher requests and return (status, message)."""
    teachers = load_teachers()
    teacher_id = (form.get('teacher_id') or '').strip()

    if action == 'add':
        name = (form.get('name') or '').strip()
        subject = (form.get('subject') or '').strip() or 'General'
        password = (form.get('password') or '').strip()
        if not teacher_id or not name or not password:
            return 'error', 'Teacher ID, Full Name, and Password are required.'
        existing_role = id_exists_anywhere(teacher_id)
        if existing_role in ('admin', 'student'):
            return 'error', f'ID "{teacher_id}" is already in use. Choose a unique Teacher ID.'
        if existing_role == 'teacher':
            return 'error', f'Teacher ID "{teacher_id}" already exists.'
        teachers.append({
            'TeacherID': teacher_id,
            'Password': hash_password(password),
            'Name': name,
            'Subject': subject,
        })
        save_teachers(teachers)
        return 'success', f'Added teacher {name} ({teacher_id}) for {subject}.'

    if action == 'update':
        name = (form.get('name') or '').strip()
        subject = (form.get('subject') or '').strip() or 'General'
        password = (form.get('password') or '').strip()
        if not teacher_id or not name:
            return 'error', 'Teacher ID and Name are required.'
        for teacher in teachers:
            if teacher['TeacherID'] == teacher_id:
                teacher['Name'] = name
                teacher['Subject'] = subject
                if password:
                    teacher['Password'] = hash_password(password)
                save_teachers(teachers)
                return 'success', f'Updated teacher {teacher_id} ({name} · {subject}).'
        return 'error', f'Teacher ID "{teacher_id}" was not found.'

    if action == 'delete':
        remaining = [t for t in teachers if t['TeacherID'] != teacher_id]
        if len(remaining) == len(teachers):
            return 'error', f'Teacher ID "{teacher_id}" was not found.'
        save_teachers(remaining)
        return 'success', f'Removed teacher "{teacher_id}".'

    return 'error', 'Unknown action.'


@app.route('/manage-teachers', methods=['GET', 'POST'])
def manage_teachers():
    """Department Admin only: manage all faculty/teacher accounts."""
    role = _current_role()
    if role != 'admin':
        return _redirect_for_role(role)

    if request.method == 'POST':
        status, message = _handle_teacher_action(request.form.get('action'), request.form)
        session['teacher_mgmt_feedback'] = {'status': status, 'message': message}
        return redirect(url_for('manage_teachers'))

    feedback = session.pop('teacher_mgmt_feedback', None)
    teachers = load_teachers()
    return render_template('manage_teachers.html', teachers=teachers, feedback=feedback)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))


# Error handlers
@app.errorhandler(404)
def page_not_found(e):
    return render_template(
        'error.html',
        error="Page not found",
        message="The page you're looking for doesn't exist.",
    ), 404


@app.errorhandler(500)
def internal_error(e):
    return render_template(
        'error.html',
        error="Internal server error",
        message="Something went wrong. Please try again.",
    ), 500


@app.route('/dashboard-login', methods=['GET', 'POST'])
def dashboard_login():
    error = None
    if request.method == 'POST':
        sid = (request.form.get('student-id') or '').strip()
        pw = request.form.get('password') or ''
        student = authenticate_student(sid, pw)
        if student:
            _clear_auth_session()
            session['role'] = 'student'
            session['student_id'] = student['StudentID']
            session['student_name'] = student['Name']
            return redirect(url_for('student_dashboard'))
        error = 'Invalid Student ID or Password.'
    return render_template('dashboard_login.html', error=error)


@app.route('/student-dashboard')
def student_dashboard():
    if _current_role() != 'student':
        return redirect(url_for('dashboard_login'))

    student_id = session['student_id']
    student_obj = next((s for s in load_students() if s['StudentID'] == student_id), None)
    student_name = student_obj['Name'] if student_obj else session.get('student_name', '')
    teachers_map = {t['TeacherID']: t['Name'] for t in load_teachers()}

    records = load_attendance_records()
    all_sessions = {
        (row['Date'], row['TeacherID'], row['Subject'])
        for row in records if row['Date']
    }
    attendance_records = []
    present_sessions = set()
    today = datetime.now().strftime('%Y-%m-%d')
    marked_today = False

    for row in records:
        if row['StudentID'] == student_id:
            teacher_label = teachers_map.get(row['TeacherID'], row['TeacherID'])
            attendance_records.append({
                'date': row['Date'],
                'time': row['Time'],
                'status': row['Attendance'],
                'subject': row['Subject'],
                'teacher': teacher_label,
            })
            if row['Attendance'] == 'Present':
                present_sessions.add((row['Date'], row['TeacherID'], row['Subject']))
                if row['Date'] == today:
                    marked_today = True

    missed_sessions = sorted(list(all_sessions - present_sessions))
    missed_days = [f"{d} · {subj}" for (d, _tid, subj) in missed_sessions]
    total_sessions = len(all_sessions)
    present_count = len(present_sessions)
    attendance_percentage = round((present_count / total_sessions) * 100, 2) if total_sessions > 0 else 0

    return render_template(
        'student_dashboard.html',
        student_id=student_id,
        student_name=student_name,
        attendance_records=attendance_records,
        missed_days=missed_days,
        attendance_percentage=attendance_percentage,
        marked_today=marked_today,
        today_date=today,
    )


if __name__ == '__main__':
    print(f"\nStarting QR Based Attendance Server...")
    print(f"Local URL:   http://localhost:{PORT}")
    print(f"Network URL: http://{LAN_IP}:{PORT}\n")

    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(debug=debug_mode, host='0.0.0.0', port=PORT)
