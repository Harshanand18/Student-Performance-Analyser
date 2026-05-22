#!/usr/bin/env python3
"""
Student Performance Analyzer (SPA)
A production-ready Python + MySQL CLI application for institutional academic administration.
Provides secure RBAC, robust CRUD operations, performance analytics, and security audit logs.
"""

import csv
import datetime
import getpass
import hashlib
import os
import mysql.connector

# GLOBAL CONFIGURATIONS & STATE

DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": "12345678",
    "database": "spa_enhanced_db"
}

current_user = {
    "id": None,
    "username": None,
    "role": None,
    "student_id": None
}


# UI UTILITIES & PRESENTATION


def print_table(headers, rows):
    """
    Renders structured rows of data as plain text.
    """
    if not rows:
        print("\n   No records found.\n")
        return

    # Deep copy and string conversion of all cells
    str_rows = [[str(cell) for cell in row] for row in rows]

    # Calculate required column widths
    col_widths = [len(header) for header in headers]
    for row in str_rows:
        for idx, cell in enumerate(row):
            if idx < len(col_widths):
                col_widths[idx] = max(col_widths[idx], len(cell))
            else:
                col_widths.append(len(cell))

    # Format descriptors
    row_fmt = "  ".join(f"{{:<{width}}}" for width in col_widths)

    print()
    print(row_fmt.format(*headers))
    for row in str_rows:
        print(row_fmt.format(*row))
    print()


# DATABASE & AUTHENTICATION

def get_connection():
    """
    Establishes and returns a connection to the MySQL database.
    Wraps connection errors gracefully.
    """
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        return conn
    except mysql.connector.Error as err:
        print(f"\n[Database Connection Error]: {err}")
        print("   Please ensure MySQL is running and DB_CONFIG has the correct credentials.")
        return None


def hash_password(password):
    """
    Computes the SHA-256 hash of a plain-text password for secure storage.
    """
    return hashlib.sha256(password.encode('utf-8')).hexdigest()


def log_audit(action, details=''):
    """
    Registers system-wide security actions directly to the database.
    This function is crash-safe to ensure auditing failures never interrupt core functionality.
    """
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cursor = conn.cursor()
        user_id = current_user.get("id")
        query = "INSERT INTO audit_log (user_id, action, details) VALUES (%s, %s, %s)"
        cursor.execute(query, (user_id, action, details))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception:
        # Silently absorb errors to prevent system crash
        pass


def login():
    """
    Prompts and authenticates credentials, assigning global user sessions.
    """
    print("\nSECURE SYSTEM LOGIN")
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")

    if not username or not password:
        print("\n[Error] Username and password fields are required.")
        log_audit("LOGIN_FAILURE", f"Blank username/password submission attempt for: '{username}'")
        return False

    password_hash = hash_password(password)
    conn = get_connection()
    if not conn:
        return False

    try:
        cursor = conn.cursor(dictionary=True)
        query = "SELECT id, username, password_hash, role, is_active FROM users WHERE username = %s"
        cursor.execute(query, (username,))
        user = cursor.fetchone()

        if user:
            if not user['is_active']:
                print("\n[Error] Account Deactivated. Contact your System Administrator.")
                log_audit("LOGIN_FAILURE", f"Deactivated account access attempt by '{username}'")
                return False

            if user['password_hash'] == password_hash:
                current_user["id"] = user["id"]
                current_user["username"] = user["username"]
                current_user["role"] = user["role"]

                # Fetch linked student record id if current user is a student
                if user["role"] == "student":
                    cursor.execute("SELECT id FROM students WHERE user_id = %s", (user["id"],))
                    student_record = cursor.fetchone()
                    if student_record:
                        current_user["student_id"] = student_record["id"]

                print(f"\n[Success] Access Granted! Welcome, {username.upper()} ({user['role'].upper()}).")
                log_audit("LOGIN_SUCCESS", f"User '{username}' logged in successfully.")
                return True
            else:
                print("\n[Error] Invalid username or password.")
                log_audit("LOGIN_FAILURE", f"Failed authentication for user: '{username}'")
        else:
            print("\n[Error] Invalid username or password.")
            log_audit("LOGIN_FAILURE", f"Non-existent account login attempted: '{username}'")

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during authentication]: {err}")
    finally:
        cursor.close()
        conn.close()

    return False


# STUDENT CRUD OPERATIONS

def add_student():
    """
    Inserts a new student profile into the repository (Admin/Faculty only).
    """
    if current_user["role"] not in ["admin", "faculty"]:
        print("\n[Error] Access Denied: Insufficient permissions to add student profiles.")
        return

    print("\nADD NEW STUDENT")

    name = input("Enter Student Full Name: ").strip()
    if not name:
        print("[Error] Full Name is required.")
        return

    department = input("Enter Academic Department: ").strip()
    if not department:
        print("[Error] Department is required.")
        return

    try:
        marks_str = input("Enter Grade Marks (0.00 - 100.00): ").strip()
        marks = float(marks_str)
        if not (0 <= marks <= 100):
            print("[Error] Input Constraint Error: Marks must be within 0.00 to 100.00.")
            return
    except ValueError:
        print("[Error] Input Format Error: Marks must be a valid numeric decimal.")
        return

    # Option to link newly added student profile to user account
    user_id = None
    link_user = input("Map this profile to a system user login account? (y/n): ").strip().lower()
    if link_user == 'y':
        conn = get_connection()
        if conn:
            try:
                cursor = conn.cursor(dictionary=True)
                # Fetch system students with no profiles linked
                query = """
                    SELECT u.id, u.username 
                    FROM users u 
                    LEFT JOIN students s ON u.id = s.user_id 
                    WHERE u.role = 'student' AND s.id IS NULL AND u.is_active = TRUE
                """
                cursor.execute(query)
                unlinked = cursor.fetchall()

                if not unlinked:
                    print("[Warning] No unlinked student user credentials available. Creating with NULL user link.")
                else:
                    print("\nUnlinked Student Accounts:")
                    for account in unlinked:
                        print(f"  [ID: {account['id']}] - User: {account['username']}")
                    u_id_input = input("\nEnter User ID to link (or press Enter to skip): ").strip()
                    if u_id_input:
                        try:
                            chosen = int(u_id_input)
                            if any(u['id'] == chosen for u in unlinked):
                                user_id = chosen
                            else:
                                print("[Error] Invalid selection. Profile will have NULL user map.")
                        except ValueError:
                            print("[Error] Non-integer format. Profile will have NULL user map.")
            except mysql.connector.Error as err:
                print(f"[Warning] Error scanning users: {err}")
            finally:
                cursor.close()
                conn.close()

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "INSERT INTO students (name, department, marks, user_id) VALUES (%s, %s, %s, %s)"
        cursor.execute(query, (name, department, marks, user_id))
        conn.commit()

        new_student_id = cursor.lastrowid
        print(f"\n[Success] Student '{name}' was successfully recorded with ID: {new_student_id}!")
        log_audit("INSERT_STUDENT", f"Added student '{name}' (ID: {new_student_id}, Dept: {department}, Marks: {marks})")
    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during insert]: {err}")
    finally:
        cursor.close()
        conn.close()


def view_students():
    """
    Retrieves and displays all student profiles in a tabular layout (Admin/Faculty only).
    """
    if current_user["role"] not in ["admin", "faculty"]:
        print("\n[Error] Access Denied: Insufficient permissions to view directory.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "SELECT id, name, department, marks, user_id, enrolled_at FROM students ORDER BY id"
        cursor.execute(query)
        rows = cursor.fetchall()

        headers = ["Student ID", "Name", "Department", "Marks", "Linked User ID", "Enrolled At"]
        print("\nCOMPLETE ACADEMIC DIRECTORY")
        print_table(headers, rows)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error reading student list]: {err}")
    finally:
        cursor.close()
        conn.close()


def search_by_dept():
    """
    Performs case-insensitive searches to locate students within a targeted department.
    """
    if current_user["role"] not in ["admin", "faculty"]:
        print("\n[Error] Access Denied: Insufficient permissions to search.")
        return

    dept = input("\nEnter department query string: ").strip()
    if not dept:
        print("[Error] Search keyword cannot be empty.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "SELECT id, name, department, marks, user_id, enrolled_at FROM students WHERE LOWER(department) = LOWER(%s) ORDER BY id"
        cursor.execute(query, (dept,))
        rows = cursor.fetchall()

        headers = ["Student ID", "Name", "Department", "Marks", "Linked User ID", "Enrolled At"]
        print(f"\nSEARCH RESULTS FOR DEPT: '{dept.upper()}'")
        print_table(headers, rows)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error searching by department]: {err}")
    finally:
        cursor.close()
        conn.close()


def update_student():
    """
    Modifies marks or department details of a student record (Admin/Faculty only).
    """
    if current_user["role"] not in ["admin", "faculty"]:
        print("\n[Error] Access Denied: Insufficient permissions to modify profiles.")
        return

    s_id_input = input("\nEnter Student ID to update: ").strip()
    if not s_id_input:
        print("[Error] Student ID is required.")
        return

    try:
        student_id = int(s_id_input)
    except ValueError:
        print("[Error] Invalid format: Student ID must be an integer.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor(dictionary=True)
        # Verify student exists
        cursor.execute("SELECT id, name, department, marks FROM students WHERE id = %s", (student_id,))
        student = cursor.fetchone()

        if not student:
            print(f"[Error] Student with ID {student_id} was not found.")
            return

        print(f"\nEditing Profile: {student['name']} | Dept: {student['department']} | Marks: {student['marks']}")

        new_dept = input(f"New Department [{student['department']}] (Press Enter to keep): ").strip()
        if not new_dept:
            new_dept = student['department']

        new_marks_str = input(f"New Marks [{student['marks']}] (Press Enter to keep): ").strip()
        if not new_marks_str:
            new_marks = student['marks']
        else:
            try:
                new_marks = float(new_marks_str)
                if not (0 <= new_marks <= 100):
                    print("[Error] Input Constraint Error: Marks must be within 0.00 to 100.00.")
                    return
            except ValueError:
                print("[Error] Input Format Error: Marks must be a valid numeric decimal.")
                return

        # Perform execution
        cursor.execute(
            "UPDATE students SET department = %s, marks = %s WHERE id = %s",
            (new_dept, new_marks, student_id)
        )
        conn.commit()

        print(f"\n[Success] Profile with ID {student_id} was updated successfully!")
        log_audit(
            "UPDATE_STUDENT",
            f"Updated student ID {student_id} ({student['name']}). "
            f"Old: [Dept: {student['department']}, Marks: {student['marks']}], "
            f"New: [Dept: {new_dept}, Marks: {new_marks}]"
        )

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during update]: {err}")
    finally:
        cursor.close()
        conn.close()


def delete_student():
    """
    Deletes a student record permanently from the repository (Admin only).
    """
    if current_user["role"] != "admin":
        print("\n[Error] Access Denied: Only Administrators hold student deletion clearance.")
        return

    s_id_input = input("\nEnter Student ID to delete: ").strip()
    if not s_id_input:
        print("[Error] Student ID is required.")
        return

    try:
        student_id = int(s_id_input)
    except ValueError:
        print("[Error] Invalid format: Student ID must be an integer.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor(dictionary=True)
        # Check student existence
        cursor.execute("SELECT id, name FROM students WHERE id = %s", (student_id,))
        student = cursor.fetchone()

        if not student:
            print(f"[Error] Student with ID {student_id} was not found.")
            return

        confirm = input(f"[Warning] Are you sure you want to permanently delete Student '{student['name']}' (ID: {student_id})? (yes/no): ").strip().lower()
        if confirm != 'yes':
            print("[Warning] Deletion cancelled.")
            return

        cursor.execute("DELETE FROM students WHERE id = %s", (student_id,))
        conn.commit()

        print(f"\n[Success] Student '{student['name']}' (ID: {student_id}) has been removed from database.")
        log_audit("DELETE_STUDENT", f"Deleted Student '{student['name']}' (ID: {student_id})")

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during deletion]: {err}")
    finally:
        cursor.close()
        conn.close()


def view_own_record():
    """
    Fetches and displays the profile details of the logged-in student user.
    """
    if current_user["role"] != "student":
        print("\n[Error] Access Denied: Profile viewing restricted to student credentials.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "SELECT id, name, department, marks, enrolled_at FROM students WHERE user_id = %s"
        cursor.execute(query, (current_user["id"],))
        row = cursor.fetchone()

        if not row:
            print("\n[Warning] No linked academic student profile was detected for your login account.")
            print("   Please contact your Administrator to map your credentials.")
            return

        headers = ["Student ID", "Full Name", "Department", "Marks Assigned", "Date Enrolled"]
        print("\nPERSONAL PERFORMANCE SUMMARY")
        print_table(headers, [row])

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error fetching personal file]: {err}")
    finally:
        cursor.close()
        conn.close()


# PERFORMANCE ANALYTICS & DASHBOARD

def dashboard():
    """
    Presents general metrics on enrollment and marks (Total, Mean, Min, Max).
    """
    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "SELECT COUNT(*), AVG(marks), MAX(marks), MIN(marks) FROM students"
        cursor.execute(query)
        metrics = cursor.fetchone()

        total = metrics[0]
        avg = round(metrics[1], 2) if metrics[1] is not None else 0.00
        highest = metrics[2] if metrics[2] is not None else 0.00
        lowest = metrics[3] if metrics[3] is not None else 0.00

        print("\nINSTITUTIONAL METRICS SUMMARY")
        print(f"  Total Enrolled Students : {total}")
        print(f"  Course Average Score    : {avg}%")
        print(f"  High Achievement Record  : {highest}%")
        print(f"  Minimum Performance     : {lowest}%")
        print()

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error compiling dashboard metrics]: {err}")
    finally:
        cursor.close()
        conn.close()


def view_analytics():
    """
    Exposes a submenu for deeply analyzing students' marks and grading levels.
    """
    if current_user["role"] not in ["admin", "faculty"]:
        print("\n[Error] Access Denied: Analytical reports require Admin/Faculty credentials.")
        return

    while True:
        print("\nREPORTING & METRICS HUB")
        print("  1. General Dashboard Metrics")
        print("  2. Grade Bands Distribution")
        print("  3. Department Statistics Breakdown")
        print("  4. View Top 3 Academic Achievers")
        print("  5. View Department Leaderboard")
        print("  6. Return to Main Menu")
        choice = input("Enter choice (1-6): ").strip()

        if choice == '1':
            dashboard()
        elif choice == '2':
            marks_distribution()
        elif choice == '3':
            dept_statistics()
        elif choice == '4':
            show_top_performers()
        elif choice == '5':
            dept_leaderboard()
        elif choice == '6':
            break
        else:
            print("[Error] Invalid entry. Select a value from 1 to 6.")


def marks_distribution():
    """
    Presents grade distribution counts based on strict grade boundaries.
    """
    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = """
            SELECT 
                CASE 
                    WHEN marks >= 90 THEN 'A (>= 90)'
                    WHEN marks >= 75 THEN 'B (75-89)'
                    WHEN marks >= 60 THEN 'C (60-74)'
                    WHEN marks >= 40 THEN 'D (40-59)'
                    ELSE 'F (< 40)'
                END AS grade_band,
                COUNT(*)
            FROM students
            GROUP BY grade_band
            ORDER BY grade_band;
        """
        cursor.execute(query)
        rows = cursor.fetchall()

        headers = ["Grade Band", "Count"]
        print("\nGRADE CLASSIFICATION")
        print_table(headers, rows)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during grade analysis]: {err}")
    finally:
        cursor.close()
        conn.close()


def dept_statistics():
    """
    Generates academic breakdowns grouped by stream or department.
    """
    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = """
            SELECT department, COUNT(*), ROUND(AVG(marks), 2), MAX(marks), MIN(marks)
            FROM students
            GROUP BY department
            ORDER BY department
        """
        cursor.execute(query)
        rows = cursor.fetchall()

        headers = ["Department", "Size", "Class Average", "Highest Score", "Lowest Score"]
        print("\nDEPARTMENT PERFORMANCE STATS")
        print_table(headers, rows)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error gathering department statistics]: {err}")
    finally:
        cursor.close()
        conn.close()


def show_top_performers():
    """
    Renders a table showcasing the top 3 scoring students across all streams.
    """
    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "SELECT name, department, marks FROM students ORDER BY marks DESC LIMIT 3"
        cursor.execute(query)
        rows = cursor.fetchall()

        ranked = []
        for idx, row in enumerate(rows, 1):
            ranked.append((idx, row[0], row[1], f"{row[2]}%"))

        headers = ["Rank Position", "Student Name", "Department", "Final Marks"]
        print("\nGLOBAL TOP 3 ACADEMIC LEADERS")
        print_table(headers, ranked)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error extracting top achievers]: {err}")
    finally:
        cursor.close()
        conn.close()


def dept_leaderboard():
    """
    Ranks university departments by comparing average marks.
    """
    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = """
            SELECT department, ROUND(AVG(marks), 2) AS avg_marks
            FROM students
            GROUP BY department
            ORDER BY avg_marks DESC
        """
        cursor.execute(query)
        rows = cursor.fetchall()

        ranked = [(rank, row[0], f"{row[1]}%") for rank, row in enumerate(rows, 1)]

        headers = ["Rank Order", "Department Name", "Average Score"]
        print("\nDEPARTMENT PERFORMANCE LEADERBOARD")
        print_table(headers, ranked)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error computing leaderboard]: {err}")
    finally:
        cursor.close()
        conn.close()


def add_bonus_marks():
    """
    Adjusts all students' grades upwards by an input increment, capped at 100.
    """
    if current_user["role"] not in ["admin", "faculty"]:
        print("\n[Error] Access Denied: Bonus mark allocation requires Admin/Faculty clearance.")
        return

    val_input = input("\nEnter bonus score to award globally (e.g. 5.00): ").strip()
    if not val_input:
        print("[Error] Value cannot be empty.")
        return

    try:
        bonus = float(val_input)
        if bonus <= 0:
            print("[Error] Input Constraint Error: Bonus marks must be positive.")
            return
    except ValueError:
        print("[Error] Input Format Error: Bonus value must be decimal numeric.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "UPDATE students SET marks = LEAST(marks + %s, 100.00)"
        cursor.execute(query, (bonus,))
        conn.commit()

        affected = cursor.rowcount
        print(f"\n[Success] Successfully added {bonus} bonus marks to {affected} students (Max limit: 100.00)!")
        log_audit("BONUS_MARKS", f"Added {bonus} bonus marks to all students (Affected rows: {affected}).")

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during bulk update]: {err}")
    finally:
        cursor.close()
        conn.close()


def export_high_performers():
    """
    Aggregates student records performing above average and writes them to a timestamped CSV.
    """
    if current_user["role"] not in ["admin", "faculty"]:
        print("\n[Error] Access Denied: CSV exporting requires Admin/Faculty credentials.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT AVG(marks) FROM students")
        avg_res = cursor.fetchone()
        avg = round(avg_res["AVG(marks)"], 2) if avg_res["AVG(marks)"] is not None else 0.0

        query = """
            SELECT id, name, department, marks, enrolled_at 
            FROM students 
            WHERE marks > (SELECT AVG(marks) FROM students)
            ORDER BY marks DESC
        """
        cursor.execute(query)
        records = cursor.fetchall()

        if not records:
            print(f"\n[Warning] No records found above current class average of {avg}%.")
            return

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"high_performers_{ts}.csv"

        with open(filename, mode='w', newline='', encoding='utf-8') as f:
            fields = ["id", "name", "department", "marks", "enrolled_at"]
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for r in records:
                r["marks"] = float(r["marks"])
                r["enrolled_at"] = str(r["enrolled_at"])
                writer.writerow(r)

        print(f"\n[Success] Data exported to file '{filename}'")
        print(f"   (Calculated average threshold: {avg}%. Exported {len(records)} students.)")
        log_audit("EXPORT_HIGH_PERFORMERS", f"Exported {len(records)} high performers to '{filename}' (Class Avg: {avg}%).")

    except (mysql.connector.Error, IOError) as err:
        print(f"\n[Error] [Export failure]: {err}")
    finally:
        cursor.close()
        conn.close()


# USER MANAGEMENT & CONTROLS

def create_user():
    """
    Creates login credentials for users and integrates student profiles if necessary.
    """
    if current_user["role"] != "admin":
        print("\n[Error] Access Denied: Administrators only hold permission to manage system logins.")
        return

    print("\nCREATE SYSTEM USER")

    username = input("Choose Username: ").strip()
    if not username:
        print("[Error] Username is required.")
        return

    pass_val = getpass.getpass("Enter Password: ")
    confirm_val = getpass.getpass("Confirm Password: ")

    if pass_val != confirm_val:
        print("[Error] Passwords do not match.")
        return

    if len(pass_val) < 6:
        print("[Error] Password must be at least 6 characters long.")
        return

    role = input("Enter User Role (admin/faculty/student): ").strip().lower()
    if role not in ['admin', 'faculty', 'student']:
        print("[Error] Invalid role selected. Options are 'admin', 'faculty', or 'student'.")
        return

    # Student metadata pre-collection to support automatic mapping
    st_name, st_dept, st_marks = "", "", 0.0
    if role == 'student':
        print("\nLINKED STUDENT RECORD PROFILE")
        st_name = input("Enter Student Full Name: ").strip()
        if not st_name:
            print("[Error] Full Name is required for student role registration.")
            return
        st_dept = input("Enter Student Department: ").strip()
        if not st_dept:
            print("[Error] Department is required for student role registration.")
            return
        try:
            st_marks_str = input("Enter Academic Marks (0.00 - 100.00): ").strip()
            st_marks = float(st_marks_str)
            if not (0 <= st_marks <= 100):
                print("[Error] Constraint Error: Marks must reside within 0.00 to 100.00.")
                return
        except ValueError:
            print("[Error] Format Error: Marks must be a valid numeric decimal.")
            return

    hashed = hash_password(pass_val)
    conn = get_connection()
    if not conn:
        return

    try:
        conn.start_transaction()
        cursor = conn.cursor()

        # Check duplicate username
        cursor.execute("SELECT id FROM users WHERE username = %s", (username,))
        if cursor.fetchone():
            print(f"[Error] Account Conflict: Username '{username}' is already registered.")
            conn.rollback()
            return

        # Insert User Account
        cursor.execute(
            "INSERT INTO users (username, password_hash, role, is_active) VALUES (%s, %s, %s, TRUE)",
            (username, hashed, role)
        )
        new_u_id = cursor.lastrowid

        # Insert linked profile if student role
        if role == 'student':
            cursor.execute(
                "INSERT INTO students (name, department, marks, user_id) VALUES (%s, %s, %s, %s)",
                (st_name, st_dept, st_marks, new_u_id)
            )

        conn.commit()
        print(f"\n[Success] User '{username}' successfully registered with role '{role.upper()}'.")
        if role == 'student':
            print(f"   (Linked student profile mapped for '{st_name}')")
        log_audit("CREATE_USER", f"Created user account '{username}' with role '{role.upper()}' (Linked profile: {role == 'student'})")

    except mysql.connector.Error as err:
        conn.rollback()
        print(f"\n[Error] [Database Error during registration transaction]: {err}")
    finally:
        cursor.close()
        conn.close()


def list_users():
    """
    Renders lists of all current user login profiles, omitting hashed passwords.
    """
    if current_user["role"] != "admin":
        print("\n[Error] Access Denied: Account indices are locked to Administrator logins.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = "SELECT id, username, role, is_active, created_at FROM users ORDER BY id"
        cursor.execute(query)
        rows = cursor.fetchall()

        formatted = []
        for row in rows:
            status = "ACTIVE" if row[3] else "DISABLED"
            formatted.append((row[0], row[1], row[2].upper(), status, row[4]))

        headers = ["User ID", "Username", "Granted Role", "Status", "Date Created"]
        print("\nREGISTERED SYSTEM ACCOUNTS")
        print_table(headers, formatted)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error loading accounts index]: {err}")
    finally:
        cursor.close()
        conn.close()


def toggle_user():
    """
    Toggles a target account's access status (Active <=> Inactive).
    """
    if current_user["role"] != "admin":
        print("\n[Error] Access Denied: Status modifications require Admin level credentials.")
        return

    u_id_input = input("\nEnter User ID to toggle (enable/disable): ").strip()
    if not u_id_input:
        print("[Error] User ID is required.")
        return

    try:
        user_id = int(u_id_input)
    except ValueError:
        print("[Error] Invalid format: User ID must be an integer.")
        return

    # Prevent self-deactivation
    if user_id == current_user["id"]:
        print("[Error] Operation Blocked: Deactivation of current login account is prohibited.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT id, username, is_active FROM users WHERE id = %s", (user_id,))
        user = cursor.fetchone()

        if not user:
            print(f"[Error] User with ID {user_id} was not found.")
            return

        new_status = not user['is_active']
        cursor.execute("UPDATE users SET is_active = %s WHERE id = %s", (new_status, user_id))
        conn.commit()

        word = "ENABLED" if new_status else "DISABLED"
        print(f"\n[Success] Account status for '{user['username']}' (ID: {user_id}) shifted to: {word}")
        log_audit("USER_STATUS_CHANGE", f"Changed status of user '{user['username']}' (ID: {user_id}) to {word}")

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during status update]: {err}")
    finally:
        cursor.close()
        conn.close()


def create_mysql_users():
    """
    Creates physical MySQL schema-level users and binds privileges (Admin only).
    """
    if current_user["role"] != "admin":
        print("\n[Error] Access Denied: Direct DB user setups require Administrator privilege.")
        return

    confirm = input("\n[Warning] Are you sure you want to regenerate physical db users and grants? (yes/no): ").strip().lower()
    if confirm != 'yes':
        print("[Warning] DB Administration action cancelled.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        actions = [
            "DROP USER IF EXISTS 'spa_admin'@'localhost'",
            "DROP USER IF EXISTS 'spa_faculty'@'localhost'",
            "DROP USER IF EXISTS 'spa_student'@'localhost'",
            "CREATE USER 'spa_admin'@'localhost' IDENTIFIED BY 'spa_admin_pass'",
            "CREATE USER 'spa_faculty'@'localhost' IDENTIFIED BY 'spa_faculty_pass'",
            "CREATE USER 'spa_student'@'localhost' IDENTIFIED BY 'spa_student_pass'",
            "GRANT ALL PRIVILEGES ON spa_enhanced_db.* TO 'spa_admin'@'localhost'",
            "GRANT SELECT, INSERT, UPDATE ON spa_enhanced_db.students TO 'spa_faculty'@'localhost'",
            "GRANT SELECT ON spa_enhanced_db.users TO 'spa_faculty'@'localhost'",
            "GRANT INSERT ON spa_enhanced_db.audit_log TO 'spa_faculty'@'localhost'",
            "GRANT SELECT ON spa_enhanced_db.view_student_grades TO 'spa_faculty'@'localhost'",
            "GRANT SELECT ON spa_enhanced_db.view_department_stats TO 'spa_faculty'@'localhost'",
            "GRANT SELECT ON spa_enhanced_db.students TO 'spa_student'@'localhost'",
            "GRANT SELECT ON spa_enhanced_db.users TO 'spa_student'@'localhost'",
            "GRANT SELECT ON spa_enhanced_db.view_student_grades TO 'spa_student'@'localhost'",
            "GRANT SELECT ON spa_enhanced_db.view_department_stats TO 'spa_student'@'localhost'",
            "FLUSH PRIVILEGES"
        ]

        for query in actions:
            cursor.execute(query)

        conn.commit()
        print("\n[Success] MySQL db users ('spa_admin', 'spa_faculty', 'spa_student') created and granted roles.")
        log_audit("CREATE_MYSQL_USERS", "Regenerated application-level database users and flushed grants.")

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error during setup]: {err}")
    finally:
        cursor.close()
        conn.close()


def view_audit_log():
    """
    Fetches the latest 20 database transactions from the audit log (Admin only).
    """
    if current_user["role"] != "admin":
        print("\n[Error] Access Denied: Security trails require Administrator logins.")
        return

    conn = get_connection()
    if not conn:
        return

    try:
        cursor = conn.cursor()
        query = """
            SELECT a.id, COALESCE(u.username, 'VISITOR/SYSTEM'), a.action, a.details, a.timestamp 
            FROM audit_log a 
            LEFT JOIN users u ON a.user_id = u.id 
            ORDER BY a.timestamp DESC 
            LIMIT 20
        """
        cursor.execute(query)
        rows = cursor.fetchall()

        headers = ["Log ID", "Authorized User", "Action Type", "Description Details", "Timestamp"]
        print("\nSECURITY TRANSACTION LOGS")
        print_table(headers, rows)

    except mysql.connector.Error as err:
        print(f"\n[Error] [Database Error loading security log]: {err}")
    finally:
        cursor.close()
        conn.close()


# INTERACTIVE CLI MENUS

def menu_admin():
    """
    Admin control board routing loop.
    """
    while True:
        print("\nADMINISTRATOR PANEL")
        print("  1. Student Record Operations (CRUD)")
        print("  2. Analytics & Visual Reports Hub")
        print("  3. Create New System User Account")
        print("  4. View All Registered User Accounts")
        print("  5. Toggle User Active/Inactive Status")
        print("  6. Recreate MySQL Application Users & Grants")
        print("  7. View Security Audit Trail (Latest 20)")
        print("  8. Log Out Session")
        choice = input("Enter choice (1-8): ").strip()

        if choice == '1':
            while True:
                print("\nSTUDENT CRUD SERVICES (ADMIN)")
                print("  1. Add Student Profile")
                print("  2. View Tabular Student Records")
                print("  3. Search Student Records by Dept")
                print("  4. Update Student Details")
                print("  5. Delete Student Record")
                print("  6. Return to Admin Control Panel")
                crud = input("Enter option (1-6): ").strip()
                if crud == '1':
                    add_student()
                elif crud == '2':
                    view_students()
                elif crud == '3':
                    search_by_dept()
                elif crud == '4':
                    update_student()
                elif crud == '5':
                    delete_student()
                elif crud == '6':
                    break
                else:
                    print("[Error] Invalid entry.")
        elif choice == '2':
            while True:
                print("\nANALYTICS & EXPORTS (ADMIN)")
                print("  1. Open Interactive Analytics Hub")
                print("  2. Grant Bulk Bonus Marks")
                print("  3. Export High Performers to CSV")
                print("  4. Return to Admin Control Panel")
                an_ch = input("Enter option (1-4): ").strip()
                if an_ch == '1':
                    view_analytics()
                elif an_ch == '2':
                    add_bonus_marks()
                elif an_ch == '3':
                    export_high_performers()
                elif an_ch == '4':
                    break
                else:
                    print("[Error] Invalid entry.")
        elif choice == '3':
            create_user()
        elif choice == '4':
            list_users()
        elif choice == '5':
            toggle_user()
        elif choice == '6':
            create_mysql_users()
        elif choice == '7':
            view_audit_log()
        elif choice == '8':
            log_audit("LOGOUT", f"User '{current_user['username']}' logged out.")
            print(f"\nGoodbye, {current_user['username'].upper()}!")
            for key in current_user:
                current_user[key] = None
            break
        else:
            print("[Error] Invalid choice. Select a value from 1 to 8.")


def menu_faculty():
    """
    Faculty board routing loop.
    """
    while True:
        print("\nFACULTY CONTROL PANEL")
        print("  1. Add Student Profile")
        print("  2. View Tabular Student Records")
        print("  3. Search Student Records by Dept")
        print("  4. Update Student Details")
        print("  5. Open Interactive Analytics Hub")
        print("  6. Grant Bulk Bonus Marks")
        print("  7. Export High Performers to CSV")
        print("  8. Log Out Session")
        choice = input("Enter choice (1-8): ").strip()

        if choice == '1':
            add_student()
        elif choice == '2':
            view_students()
        elif choice == '3':
            search_by_dept()
        elif choice == '4':
            update_student()
        elif choice == '5':
            view_analytics()
        elif choice == '6':
            add_bonus_marks()
        elif choice == '7':
            export_high_performers()
        elif choice == '8':
            log_audit("LOGOUT", f"User '{current_user['username']}' logged out.")
            print(f"\nGoodbye, {current_user['username'].upper()}!")
            for key in current_user:
                current_user[key] = None
            break
        else:
            print("[Error] Invalid choice. Select a value from 1 to 8.")


def menu_student():
    """
    Student board routing loop.
    """
    while True:
        print("\nSTUDENT PROFILE PORTAL")
        print("  1. View My Academic Record")
        print("  2. View Performance Dashboard Summary")
        print("  3. View Global Top 3 Performers")
        print("  4. Log Out Session")
        choice = input("Enter choice (1-4): ").strip()

        if choice == '1':
            view_own_record()
        elif choice == '2':
            dashboard()
        elif choice == '3':
            show_top_performers()
        elif choice == '4':
            log_audit("LOGOUT", f"User '{current_user['username']}' logged out.")
            print(f"\nGoodbye, {current_user['username'].upper()}!")
            for key in current_user:
                current_user[key] = None
            break
        else:
            print("[Error] Invalid choice. Select a value from 1 to 4.")


def main():
    """
    Core entrypoint processing loop. Handles startup credentials checking
    and role-based routing.
    """
    while True:
        print("\nACADEMIC PORTAL")
        print("  1. Secure Portal Login")
        print("  2. Close Application")
        choice = input("Enter option (1-2): ").strip()

        if choice == '1':
            if login():
                # Route session to targeted panel based on RBAC
                role = current_user["role"]
                if role == "admin":
                    menu_admin()
                elif role == "faculty":
                    menu_faculty()
                elif role == "student":
                    menu_student()
        elif choice == '2':
            print("\nClosing Student Performance Analyzer. Have a wonderful day!")
            break
        else:
            print("[Error] Invalid selection. Please choose option 1 or 2.")


if __name__ == "__main__":
    main()
