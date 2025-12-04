import sqlite3
import os
import bcrypt

def get_db():
    # Ensure we always work with the database file located in the backend folder
    base_dir = os.path.dirname(__file__)
    db_path = os.path.join(base_dir, "securedocs.db")
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            first_name TEXT,
            last_name TEXT,
            address TEXT,
            date_of_birth TEXT,
            is_blocked INTEGER DEFAULT 0
        );
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mfa_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            code TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS shared_documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            document_type TEXT NOT NULL,
            document_content TEXT NOT NULL,
            document_name TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(sender_id) REFERENCES users(id),
            FOREIGN KEY(recipient_id) REFERENCES users(id)
        );
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS access_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            employee_id INTEGER NOT NULL,
            manager_id INTEGER,
            status TEXT NOT NULL DEFAULT 'pending',
            requested_at TEXT NOT NULL,
            responded_at TEXT,
            FOREIGN KEY(employee_id) REFERENCES users(id),
            FOREIGN KEY(manager_id) REFERENCES users(id)
        );
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            message_text TEXT NOT NULL,
            encryption_type TEXT NOT NULL,
            encryption_key TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(sender_id) REFERENCES users(id),
            FOREIGN KEY(recipient_id) REFERENCES users(id)
        );
    """)
    # Add approved column to users table if it doesn't exist
    cursor.execute("PRAGMA table_info(users)")
    cols = [c[1] for c in cursor.fetchall()]
    if 'approved' not in cols:
        try:
            cursor.execute("ALTER TABLE users ADD COLUMN approved INTEGER DEFAULT 0")
        except Exception:
            pass
    # Add manager_id column to users table if it doesn't exist
    if 'manager_id' not in cols:
        try:
            cursor.execute("ALTER TABLE users ADD COLUMN manager_id INTEGER")
        except Exception:
            pass
    # If database already existed without the new columns, try adding them
    cursor.execute("PRAGMA table_info(users)")
    cols = [c[1] for c in cursor.fetchall()]
    if 'address' not in cols:
        try:
            cursor.execute("ALTER TABLE users ADD COLUMN address TEXT")
        except Exception:
            pass
    if 'date_of_birth' not in cols:
        try:
            cursor.execute("ALTER TABLE users ADD COLUMN date_of_birth TEXT")
        except Exception:
            pass
    if 'first_name' not in cols:
        try:
            cursor.execute("ALTER TABLE users ADD COLUMN first_name TEXT")
        except Exception:
            pass
    if 'last_name' not in cols:
        try:
            cursor.execute("ALTER TABLE users ADD COLUMN last_name TEXT")
        except Exception:
            pass

    # Create a default manager user (insert if not exists)
    admin_email = 'feditn8@gmail.com'
    admin_password = 'AdminPassword123'
    hashed = bcrypt.hashpw(admin_password.encode(), bcrypt.gensalt()).decode()
    cursor.execute("INSERT OR IGNORE INTO users (email, password, role, first_name, last_name, address, date_of_birth) VALUES (?, ?, ?, ?, ?, ?, ?)", (admin_email, hashed, 'admin', 'Fedi', 'Admin', 'HQ', '1990-01-01'))

    # (No duplicate migrations)


    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
