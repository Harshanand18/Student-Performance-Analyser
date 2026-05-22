# Student Performance Analyzer (SPA)

Student Performance Analyzer (SPA) is a production-ready, highly secure, role-based terminal application written in Python and backed by a MySQL database. It is designed for educational institutions to manage student records, view detailed performance analytics, manage system users, and keep a secure, comprehensive audit log of database activities.

---

## 🌟 Key Features

### 1. Database & Authentication
- **Secure Authentication:** Passwords are securely hashed with SHA-256 before verification and database storage.
- **Audit Logging:** System automatically logs all logins, logouts, user creations, data modifications (inserts, updates, deletes), and administrative events.
- **MySQL User Roles:** Configured with specific GRANT privileges mapped to specialized administrative, faculty, and student application roles.

### 2. Role-Based Access Control (RBAC)
- **ADMIN:** Full privileges including standard CRUD, student profile links, user creation/toggling, audit log viewing, SQL user management, and advanced analytics.
- **FACULTY:** Management of student records (Add, View, Update), dashboard metrics, analytics, and CSV exports. *No deletion rights.*
- **STUDENT:** Read-only view of their personal performance record, global leaderboard (Top 3 Performers), and overall class dashboard.

### 3. Student CRUD Operations
- **Add Student:** Insert a student record with name, department, and numeric marks.
- **View Tabular Records:** Beautifully formatted ASCII tables displaying student records.
- **Case-Insensitive Search:** Query student entries filtered by department name.
- **Update Student:** Edit academic department and marks with comprehensive validation.
- **Delete Student:** Permanent record removal (strictly Admin-only).

### 4. Advanced Analytics & Dashboards
- **Performance Summary Dashboard:** Quick look at student enrollment count, average grade, max grade, and min grade.
- **Grade Distribution:** Groups scores into letter grades (A, B, C, D, F) matching institutional rules:
  - **A:** $\ge 90$
  - **B:** $75 - 89$
  - **C:** $60 - 74$
  - **D:** $40 - 59$
  - **F:** $< 40$
- **Top Performers & Department Leaderboards:** Highlighting outstanding academic success and average performance by stream.
- **Bulk Adjustments:** Admin/Faculty can apply bonus marks capped at 100.
- **CSV Export:** Package outstanding students (marks above average) into a timestamped file (`high_performers_YYYYMMDD_HHMMSS.csv`).

---

## 📂 Folder Structure

```text
DBMS/
│
├── PRN_analyzer.py      # Main Python Terminal Application code
├── PRN_setup.sql        # Database initialization & configuration script
├── PRN_queries.txt      # SQL reference catalog for review
├── requirements.txt     # Application Python dependencies
├── build_exe.bat        # Windows build script using PyInstaller
└── README.md            # Project guide and documentation (this file)
```

---

## 🔑 Default Login Credentials

Passwords must be keyed in using safe echo-less prompt inputs (`getpass`).

| Username | Password | Role | Description |
| :--- | :--- | :--- | :--- |
| `admin` | `admin123` | Admin | Full Access Administrator |
| `faculty` | `faculty123` | Faculty | Records Handler and Analytics Viewer |
| `student` | `student123` | Student | Individual Viewer and Leaderboard |

---

## 🛠️ Installation & MySQL Setup

### Prerequisites
- **Python** 3.8 or higher.
- **MySQL Server** 8.0+ running locally.

### Step 1: Create Database and Seed Sample Data
Log in to your MySQL terminal as root and run the setup script:

```bash
mysql -u root -p < PRN_setup.sql
```
*Note: Make sure your MySQL root user password matches the one in `DB_CONFIG` or modify `PRN_analyzer.py`'s connection details to fit your environment.*

### Step 2: Install Python Dependencies
Install the required packages using pip:

```bash
pip install -r requirements.txt
```

---

## 🚀 Running the Application

To launch the command-line interface, execute the following command:

```bash
python PRN_analyzer.py
```

### Building a Standalone Executable (Optional)
If you wish to compile the application into a standalone binary on Windows, run the provided batch script:

```cmd
build_exe.bat
```
This builds an executable inside the `dist/` directory.

---

## 🔒 Security Design Highlights
1. **Parameterized Queries:** Prevents SQL Injection vulnerabilities under all circumstances. String formatting (`%` or `f-strings`) is never utilized to interpolate arguments inside SQL strings.
2. **Crash-Safe Audit Trails:** The logging function is isolated using defensive wrappers to ensure that failure in the logging system never crashes the core user operation.
3. **No Password Exposure:** Users are listed using clean administrative interfaces that completely hide security hashes.
