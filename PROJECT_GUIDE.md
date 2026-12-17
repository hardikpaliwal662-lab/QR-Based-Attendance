# Faculty Presentation & Viva Guide — QR Based Attendance

Use this guide when demonstrating or explaining the architecture, security model, and design choices of **QR Based Attendance** to faculty evaluators.

---

## 1. 30-Second Project Pitch
> "Manual roll calls waste 5–10 minutes per lecture and static QR attendance forms are easily bypassed by sharing QR screenshots. Our **QR Based Attendance** platform solves both problems using a three-tier Role-Based Access Control (RBAC) Flask web app where each teacher projects a **180-second expiring dynamic QR code** scoped to their subject, students scan it straight from a mobile browser camera, and attendance is verified server-side per `(StudentID, Date, TeacherID, Subject)`."

---

## 2. Live Demo Flow (Recommended Step-by-Step Order)
1. **Unified Sign-In (`/`):** Show that Department Admin, Teachers, and Students all enter through one clean portal without confusing role-selection dropdowns.
2. **Department Admin Control (`/department-dashboard`):**
   - Sign in as `dept_admin` -> show live department counters (`Teachers`, `Students`, `Check-Ins Today`, `Total Logs`).
   - Open **Manage Teachers** / **Manage Students** to demonstrate adding, updating, or removing accounts with global ID collision protection and `scrypt` hashed storage.
3. **Teacher Live QR Session (`/teacher-dashboard` → `/view-qrs`):**
   - Sign in as a Teacher -> switch/set subject -> show the **180-second live countdown bar**, **Projector Mode**, and **Rotate QR Now**.
   - Emphasize that two teachers can generate independent QR tokens simultaneously without overwriting each other.
4. **Student QR Check-In (`/scan-qr` → `/student-login` → `/mark-attendance`):**
   - Show the built-in browser camera/photo scanner (`/scan-qr`), complete check-in, and demonstrate:
     - **Anti-Bypass Guard:** Logging in via `/dashboard-login` cannot access `/mark-attendance` without scanning an active QR token.
     - **Duplicate Check Guard:** Scanning the same lecture QR twice on the same day is blocked cleanly, whereas scanning another teacher's subject QR on the same day succeeds.
5. **Self-Service Password Recovery (`/forgot-password` & `/change-password`):**
   - Show how any Admin-registered Student or Teacher can verify their ID + Registered Name to reset a forgotten password immediately, or update it anytime when logged in.
6. **CSV Export & Print Reports (`/student-details`, `/export-attendance`):**
   - Filter logs by date/status/search term and download a scoped CSV attendance report.

---

## 3. Common Viva Questions & Direct Code Answers
- **Q: How do you prevent proxy attendance via QR screenshots?**
  - Every QR embeds a cryptographically random 16-byte token (`secrets.token_urlsafe(16)`) stored in `qr_token_state.json` with a 180-second TTL (`expires_at`). Expired or rotated tokens are pruned and rejected in `validate_token_info()`. Optional CIDR allowlisting (`is_ip_allowed()`) adds campus Wi-Fi verification.
- **Q: How are passwords secured?**
  - Stored via `werkzeug.security.generate_password_hash()` (`scrypt` salted hashes) in CSV files — never stored or compared in plaintext once migrated.
- **Q: Can multiple teachers take attendance on the same day?**
  - Yes. Attendance rows store `(StudentID, Name, Attendance, Date, Time, TeacherID, Subject)`, and duplicate protection checks the composite tuple `(StudentID, Date, TeacherID, Subject)`.
- **Q: How does this deploy cleanly to PythonAnywhere without code changes?**
  - File paths are anchored to `BASE_DIR`, `Werkzeug ProxyFix` resolves `X-Forwarded-Proto` so QR codes automatically embed `https://...`, and `wsgi.py` exposes `application` directly.
- **Q: What are the current limitations & future enhancements?**
  - Flat-file CSV persistence works well at classroom scale (30–100 students) and can be migrated to SQLite/PostgreSQL via SQLAlchemy for university-wide concurrency, alongside GPS geofencing and 75% short-attendance alerts.
