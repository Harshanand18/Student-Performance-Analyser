-- DATABASE SETUP SCRIPT FOR SPA (STUDENT PERFORMANCE ANALYZER)

-- 1. Create and Use Database
CREATE DATABASE IF NOT EXISTS spa_enhanced_db;
USE spa_enhanced_db;

-- 2. Drop existing tables if they exist (order respects foreign key dependencies)
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS students;
DROP TABLE IF EXISTS users;

-- 3. Create Users Table
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL COLLATE utf8mb4_general_ci,
    password_hash CHAR(64) NOT NULL,
    role ENUM('admin', 'faculty', 'student') NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- 4. Create Students Table
CREATE TABLE students (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    department VARCHAR(50) NOT NULL COLLATE utf8mb4_general_ci,
    marks DECIMAL(5,2) NOT NULL CHECK (marks BETWEEN 0 AND 100),
    user_id INT UNIQUE NULL,
    enrolled_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- 5. Create Audit Log Table
CREATE TABLE audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    action VARCHAR(100) NOT NULL,
    details TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- 6. Insert Default Users (SHA-256 hashed passwords)
-- admin / admin123 -> 240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9
-- faculty / faculty123 -> 27041f5856c7387a997252694afb048d1aa939228ffcdbd6285b979b8da20e7a
-- student / student123 -> 703b0a3d6ad75b649a28adde7d83c6251da457549263bc7ff45ec709b0a8448b
INSERT INTO users (id, username, password_hash, role, is_active) VALUES
(1, 'admin', '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9', 'admin', TRUE),
(2, 'faculty', '27041f5856c7387a997252694afb048d1aa939228ffcdbd6285b979b8da20e7a', 'faculty', TRUE),
(3, 'student', '703b0a3d6ad75b649a28adde7d83c6251da457549263bc7ff45ec709b0a8448b', 'student', TRUE);

-- 7. Insert Sample Student Data (student user is linked to user_id = 3)
INSERT INTO students (name, department, marks, user_id) VALUES
('John Doe', 'Computer Science', 85.50, 3),
('Alice Smith', 'Computer Science', 92.00, NULL),
('Bob Johnson', 'Information Technology', 78.25, NULL),
('Charlie Brown', 'Electronics', 55.00, NULL),
('Diana Prince', 'Computer Science', 95.50, NULL),
('Evan Wright', 'Information Technology', 38.00, NULL),
('Fiona Gallagher', 'Electronics', 68.75, NULL);

-- 8. Create Optional Analytics Views for Simplified Queries
CREATE OR REPLACE VIEW view_student_grades AS
SELECT 
    id, 
    name, 
    department, 
    marks,
    CASE 
        WHEN marks >= 90 THEN 'A'
        WHEN marks >= 75 THEN 'B'
        WHEN marks >= 60 THEN 'C'
        WHEN marks >= 40 THEN 'D'
        ELSE 'F'
    END AS grade
FROM students;

CREATE OR REPLACE VIEW view_department_stats AS
SELECT 
    department,
    COUNT(*) AS total_students,
    ROUND(AVG(marks), 2) AS average_marks,
    MAX(marks) AS highest_marks,
    MIN(marks) AS lowest_marks
FROM students
GROUP BY department;

-- 9. Create MySQL Application Users and Grant Permissions
-- Drop existing users first to ensure fresh grants
DROP USER IF EXISTS 'spa_admin'@'localhost';
DROP USER IF EXISTS 'spa_faculty'@'localhost';
DROP USER IF EXISTS 'spa_student'@'localhost';

-- Create Users
CREATE USER 'spa_admin'@'localhost' IDENTIFIED BY 'spa_admin_pass';
CREATE USER 'spa_faculty'@'localhost' IDENTIFIED BY 'spa_faculty_pass';
CREATE USER 'spa_student'@'localhost' IDENTIFIED BY 'spa_student_pass';

-- Grants for spa_admin (Full database control)
GRANT ALL PRIVILEGES ON spa_enhanced_db.* TO 'spa_admin'@'localhost';

-- Grants for spa_faculty (Read, insert, update on student data, insert audit, read users)
GRANT SELECT, INSERT, UPDATE ON spa_enhanced_db.students TO 'spa_faculty'@'localhost';
GRANT SELECT ON spa_enhanced_db.users TO 'spa_faculty'@'localhost';
GRANT INSERT ON spa_enhanced_db.audit_log TO 'spa_faculty'@'localhost';
GRANT SELECT ON spa_enhanced_db.view_student_grades TO 'spa_faculty'@'localhost';
GRANT SELECT ON spa_enhanced_db.view_department_stats TO 'spa_faculty'@'localhost';

-- Grants for spa_student (Read-only access to own information and general analytics)
GRANT SELECT ON spa_enhanced_db.students TO 'spa_student'@'localhost';
GRANT SELECT ON spa_enhanced_db.users TO 'spa_student'@'localhost';
GRANT SELECT ON spa_enhanced_db.view_student_grades TO 'spa_student'@'localhost';
GRANT SELECT ON spa_enhanced_db.view_department_stats TO 'spa_student'@'localhost';

-- Apply all privilege changes
FLUSH PRIVILEGES;
