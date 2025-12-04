import sqlite3

import os
BASE_DIR = os.path.dirname(__file__)
DB_PATH = os.path.join(BASE_DIR, 'securedocs.db')

COLS = {
    'first_name': 'TEXT',
    'last_name': 'TEXT',
    'address': 'TEXT',
    'date_of_birth': 'TEXT'
}

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()
cur.execute('PRAGMA table_info(users)')
cols = [c[1] for c in cur.fetchall()]
print('Existing columns:', cols)
for col, coltype in COLS.items():
    if col not in cols:
        try:
            cur.execute(f"ALTER TABLE users ADD COLUMN {col} {coltype}")
            print(f'Added column {col}')
        except Exception as e:
            print('Error adding column', col, e)
conn.commit()
cur.execute('PRAGMA table_info(users)')
print('Updated columns:', [c[1] for c in cur.fetchall()])
conn.close()
