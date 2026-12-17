# QR Based Attendance — Dynamic Classroom Attendance System

A centralized, role-isolated classroom attendance web application built with **Python (Flask)**, **HTML5/CSS3**, and **dynamic rotating QR codes**. Teachers project a time-bound QR code in class; students scan it from any smartphone browser to authenticate and record lecture-wise attendance in seconds — with built-in anti-proxy protection, self-service password management, and CSV reporting.

**Live Hosted Demo (HTTPS):** https://hamzamansuri77.pythonanywhere.com/

---

## Live UI Showcase

![QR Based Attendance UI Showcase](docs/ui_showcase.png)

---

## Key Features & Engineering Highlights

### 1. Unified Three-Role Access Control (RBAC)
All users sign in from a single gateway (`/`) and are strictly routed based on their role stored in `admin_credentials.csv`, `teacher_credentials.csv`, or `student_credentials.csv` (with global ID uniqueness across all roles):
- **Department Admin (`/department-dashboard`):** Full control over Faculty (`/manage-teachers`), Students (`/manage-students`), department-wide attendance logs (`/student-details`), CSV exports, and emergency Admin Recovery Key management.
- **Teacher (`/teacher-dashboard`):** Independent per-teacher dynamic QR generator (`/view-qrs`) with subject switching, projector zoom mode, live countdown timer, scoped class logs, manual attendance marking/deletion, and CSV report export.
- **Student (`/student-dashboard` & `/scan-qr`):** Built-in browser camera & QR photo scanner (`html5-qrcode`), verified QR check-in (`/mark-attendance`), live attendance percentage ring, check-in timestamps, and missed session tracking.

### 2. Anti-Proxy Security Controls
- **180-Second Rotating QR Tokens:** Generated via `secrets.token_urlsafe(16)` and stored with expiration timestamps in `qr_token_state.json`. Screenshots or forwarded QR images expire automatically after 3 minutes (`TOKEN_TTL_SECONDS = 180`), and teachers can manually rotate codes on demand (`/refresh-qr`).
- **Server-Side QR Gate Enforcement:** `/mark-attendance` requires both an authenticated student session and an active validated QR token in session, preventing URL-bypass check-ins via dashboard login cookies.
- **Same-Day Multi-Lecture Support & Duplicate Guard:** Uniqueness is enforced per `(StudentID, Date, TeacherID, Subject)`, allowing students to attend multiple subjects by different faculty on the same day while blocking duplicate scans for the same lecture.
- **Salted Password Hashing & Recovery:** All passwords use `werkzeug.security` (`scrypt`) hashing. Verified users can reset forgotten passwords via `/forgot-password` or update passwords anytime from `/change-password`, while admins have an offline `.recovery_key` recovery flow.
- **Optional Campus IP Allowlisting:** Configurable CIDR network filtering (`ENFORCE_CAMPUS_ONLY`, `ALLOWED_CAMPUS_IPS`) with audit logging to `ip_access_log.csv`.

---

## System Architecture

![System Architecture](docs/system_architecture.png)

1. **Presentation Layer:** 17 responsive Jinja2 templates styled with a shared frosted-glass design system (`static/theme.css`) + `html5-qrcode` scanner.
2. **Routing & RBAC Gateway:** Flask routes with `Werkzeug ProxyFix` for reverse-proxy HTTPS header resolution (`https://...` QR URLs on cloud deployments) and strict session role guards.
3. **Core Logic & Security:** Per-teacher rotating QR engine, scrypt credential verification, duplicate lecture checks, and IP enforcement.
4. **Atomic Persistence Layer:** Temp-file atomic CSV/JSON replacement (`_atomic_replace`) resilient to rapid consecutive writes and Windows/OneDrive file locks.

### Use Case Diagram

![Use Case Diagram](docs/use_case_diagram.png)

---

## Route Reference

| Route | Role Access | Purpose |
|---|---|---|
| `/` | Public | Unified Sign-In for Admin, Teacher, and Student |
| `/forgot-password` | Public | Self-service identity-verified password reset & Admin Recovery |
| `/change-password` | Any Logged-In Role | Change password while authenticated |
| `/department-dashboard` | Department Admin | Department metrics, faculty directory & CSV export |
| `/manage-teachers` | Department Admin | Add, update (name/subject/password), or remove teachers |
| `/manage-students` | Department Admin | Add, update (name/password), or remove students |
| `/teacher-dashboard` | Teacher | Lecture stats & quick QR session launcher |
| `/view-qrs`, `/refresh-qr` | Teacher | Dynamic 180s rotating QR display with Projector Mode |
| `/student-details`, `/attendance-action` | Admin / Teacher | Filterable attendance logs, manual mark/delete & print |
| `/export-attendance` | Admin / Teacher | Scoped downloadable CSV attendance export |
| `/scan-qr` | Public / Student | In-browser live camera, image upload & URL/token QR scanner |
| `/student-login`, `/mark-attendance` | Student (QR-gated) | Validated QR attendance check-in flow |
| `/student-dashboard` | Student | Attendance percentage ring, check-in history & missed days |

---

## Project Structure

```text
Smart-Attendance-System-main/
├── app.py                     # Core Flask application, RBAC, QR engine & CSV persistence
├── wsgi.py                    # WSGI entry point for PythonAnywhere / cloud servers
├── requirements.txt           # Python dependencies (Flask, qrcode, Pillow)
├── start.bat                  # 1-click Windows launcher
├── static/
│   ├── theme.css              # Unified frosted-glass UI design system
│   ├── show_password.js       # Password visibility toggle script
│   └── images/                # Portal illustrations
├── templates/                 # 17 Jinja2 templates (base, auth, dashboards, QR, scanner)
├── docs/                      # Architecture diagram, UML use cases & UI showcase
├── admin_credentials.csv      # Department Admin store (scrypt hashed)
├── teacher_credentials.csv    # Faculty accounts & default subjects
├── student_credentials.csv    # Student enrollment accounts
├── student_data.csv           # Attendance records (StudentID, Date, TeacherID, Subject)
├── QR_Based_Attendance_Project_Report.pdf   # Complete 32-page project report
└── QR_Based_Attendance_Project_Report.docx  # Editable Word project report
```

---

## Local Quick Start (Windows / Linux)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv

# 2. Install dependencies
.\.venv\Scripts\pip.exe install -r requirements.txt

# 3. Run the application
.\.venv\Scripts\python.exe app.py
```

Or double-click `start.bat` on Windows to launch `http://localhost:5000` automatically.

### Default Demo Credentials

| Role | User ID | Default Password | Notes |
|---|---|---|---|
| Department Admin | `dept_admin` | `admin123` | Manage all teachers, students & department logs |

*(Teachers and Students are created by the Department Admin from `/manage-teachers` and `/manage-students`.)*

---

## Academic Project Credits

- **Course / Degree:** Bachelor of Technology — Computer Science and Information Technology (CSIT)
- **Institute:** IPS Academy, Institute of Engineering & Science, Indore (Affiliated to RGPV, Bhopal)
- **Session:** 2026–27
- **Project Guide:** Ms. Pooja Dhuldhoye (Assistant Professor, CSIT)
- **Team Members:**
  - Hardik Paliwal (`0808CI241092`)
  - Gambhir Gurjar (`0808CI241088`)
  - Faizan Khan (`0808CI241146`)
  - Krishna Yadav (`0808CI241091124`)
