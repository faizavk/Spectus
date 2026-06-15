import sqlite3
from config import settings

DB_PATH = settings.database_url.replace("sqlite:///", "")

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS scam_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content TEXT NOT NULL,
            scam_type TEXT,
            confidence REAL,
            category TEXT,
            source TEXT DEFAULT 'user',
            reported_at TEXT DEFAULT CURRENT_TIMESTAMP,
            votes INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS url_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            is_malicious INTEGER,
            risk_score REAL,
            reasons TEXT,
            reported_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS upi_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            description TEXT NOT NULL,
            fraud_type TEXT,
            confidence REAL,
            reported_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS community_feed (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content_type TEXT NOT NULL,
            content_preview TEXT,
            scam_category TEXT,
            location TEXT DEFAULT 'Unknown',
            upvotes INTEGER DEFAULT 0,
            reported_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.commit()
    conn.close()
    print("✅ Database initialized")

def insert_scam_report(content, scam_type, confidence, category, source="user"):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO scam_reports (content, scam_type, confidence, category, source) VALUES (?, ?, ?, ?, ?)",
        (content, scam_type, confidence, category, source)
    )
    conn.commit()
    conn.close()

def insert_community_report(content_type, content_preview, scam_category, location="Unknown"):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO community_feed (content_type, content_preview, scam_category, location) VALUES (?, ?, ?, ?)",
        (content_type, content_preview, scam_category, location)
    )
    conn.commit()
    conn.close()

def get_community_feed(limit=50):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM community_feed ORDER BY reported_at DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_scam_stats():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as total FROM scam_reports")
    total = cursor.fetchone()["total"]
    cursor.execute("SELECT scam_type, COUNT(*) as count FROM scam_reports GROUP BY scam_type ORDER BY count DESC")
    by_type = cursor.fetchall()
    cursor.execute("""
        SELECT DATE(reported_at) as date, COUNT(*) as count
        FROM scam_reports
        WHERE reported_at >= DATE('now', '-30 days')
        GROUP BY DATE(reported_at)
        ORDER BY date ASC
    """)
    trend = cursor.fetchall()
    conn.close()
    return {
        "total": total,
        "by_type": [dict(r) for r in by_type],
        "trend": [dict(r) for r in trend]
    }

def upvote_community_report(report_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE community_feed SET upvotes = upvotes + 1 WHERE id = ?", (report_id,))
    conn.commit()
    conn.close()
