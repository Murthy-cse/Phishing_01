"""
Database module for the Double Extortion Detection System.
Uses SQLite for storing security events, logs, and risk assessments.

Security features:
- Parameterized queries prevent SQL injection
- Input validation on all user-facing functions
- Secure connection settings (timeout, WAL mode)
- Error handling to prevent information leakage
"""

import sqlite3
import logging
from typing import Optional
from config import DATABASE_PATH

# Configure logging for security events
logger = logging.getLogger(__name__)

# Valid severity levels for security events
VALID_SEVERITIES = {"INFO", "WARNING", "CRITICAL", "ERROR", "DEBUG"}

# Maximum lengths for input validation
MAX_STRING_LENGTH = 5000
MAX_MODULE_LENGTH = 100
MAX_EVENT_TYPE_LENGTH = 100

# Ensure data directory exists
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

# Global callback for real-time event broadcasting
_event_broadcast_callback = None


def set_broadcast_callback(callback):
    """Set the callback function for real-time event broadcasting."""
    global _event_broadcast_callback
    _event_broadcast_callback = callback


def get_connection():
    """Get a SQLite database connection with secure settings."""
    conn = sqlite3.connect(
        DATABASE_PATH,
        timeout=30,  # Wait up to 30 seconds for locks
        isolation_level="DEFERRED"
    )
    # Enable WAL mode for better concurrency and crash recovery
    conn.execute("PRAGMA journal_mode=WAL")
    # Balance performance and safety
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.row_factory = sqlite3.Row  # Return rows as dict-like objects
    return conn


def init_db():
    """Initialize the database schema."""
    conn = get_connection()
    cursor = conn.cursor()
    
    # Security events table (phishing scans, attachment scans, etc.)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            module TEXT NOT NULL,
            severity TEXT,
            details TEXT,
            risk_score REAL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Add indexes for performance
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at)")
    
    # Phishing scan results
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS phishing_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_content TEXT,
            subject TEXT,
            phishing_score REAL,
            indicators TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Attachment scan results
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS attachment_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            file_type TEXT,
            is_suspicious INTEGER,
            indicators TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Network activity logs (simulated)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS network_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT,
            dest_ip TEXT,
            dest_port INTEGER,
            data_transferred_mb REAL,
            is_suspicious INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Ransomware behavior logs (simulated)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ransomware_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            files_modified INTEGER,
            time_window_sec INTEGER,
            is_alert INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # Double extortion risk assessments
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS risk_assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            overall_risk_score REAL,
            severity_level TEXT,
            phishing_score REAL,
            exfil_score REAL,
            encryption_score REAL,
            recommendations TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    conn.commit()
    conn.close()


def validate_input(value: Optional[str], max_length: int = MAX_STRING_LENGTH) -> str:
    """Validate and sanitize string input."""
    if value is None:
        return ""
    # Convert to string and truncate to max length
    sanitized = str(value)[:max_length]
    return sanitized


def validate_severity(severity: Optional[str]) -> str:
    """Validate severity level."""
    if severity is None:
        return "INFO"
    validated = severity.upper()
    return validated if validated in VALID_SEVERITIES else "INFO"


def validate_risk_score(score: Optional[float]) -> Optional[float]:
    """Validate risk score is within valid range."""
    if score is None:
        return None
    # Clamp to valid range [0, 100]
    return max(0.0, min(100.0, float(score)))


def log_security_event(event_type: str, module: str, severity: str = None, 
                       details: str = None, risk_score: float = None):
    """Log a security event to the database with input validation."""
    # Validate and sanitize all inputs
    event_type = validate_input(event_type, MAX_EVENT_TYPE_LENGTH)
    module = validate_input(module, MAX_MODULE_LENGTH)
    severity = validate_severity(severity)
    details = validate_input(details, MAX_STRING_LENGTH)
    risk_score = validate_risk_score(risk_score)
    
    # Default values if validation results in empty strings
    if not event_type:
        event_type = "UNKNOWN"
    if not module:
        module = "UNKNOWN"
    
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """INSERT INTO security_events (event_type, module, severity, details, risk_score)
               VALUES (?, ?, ?, ?, ?)""",
            (event_type, module, severity, details, risk_score)
        )
        conn.commit()
        event_id = cursor.lastrowid
    except Exception as e:
        logger.error(f"Database error logging security event: {e}")
        conn.rollback()
        raise
    finally:
        conn.close()
    
    # Broadcast to real-time clients if callback is set
    if _event_broadcast_callback:
        event_data = {
            "id": event_id,
            "event_type": event_type,
            "module": module,
            "severity": severity,
            "details": details,
            "risk_score": risk_score,
        }
        try:
            _event_broadcast_callback(event_data)
        except Exception:
            pass  # Ignore broadcast errors


def get_recent_events(limit: int = 50):
    """Retrieve recent security events for the log viewer."""
    # Validate and sanitize limit
    limit = max(1, min(1000, int(limit) if limit else 50))
    
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """SELECT * FROM security_events ORDER BY created_at DESC LIMIT ?""",
            (limit,)
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except Exception as e:
        logger.error(f"Database error fetching recent events: {e}")
        return []
    finally:
        conn.close()


def get_event_stats():
    """Get severity counts for chart visualization."""
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """SELECT severity, COUNT(*) as count FROM security_events 
               GROUP BY severity ORDER BY count DESC"""
        )
        rows = cursor.fetchall()
        return [{"severity": row[0], "count": row[1]} for row in rows]
    except Exception as e:
        logger.error(f"Database error fetching event stats: {e}")
        return []
    finally:
        conn.close()


def get_all_events_for_export(limit: int = 500):
    """Get events for CSV export with input validation."""
    # Validate limit to prevent excessive data export
    limit = max(1, min(5000, int(limit) if limit else 500))
    
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """SELECT id, event_type, module, severity, details, risk_score, created_at 
               FROM security_events ORDER BY created_at DESC LIMIT ?""",
            (limit,)
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]
    except Exception as e:
        logger.error(f"Database error exporting events: {e}")
        return []
    finally:
        conn.close()


def get_events_timeline(limit: int = 50):
    """Get events grouped by time for timeline chart."""
    # Validate limit
    limit = max(1, min(365, int(limit) if limit else 50))
    
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """SELECT DATE(created_at) as date, severity, COUNT(*) as count 
               FROM security_events 
               GROUP BY DATE(created_at), severity 
               ORDER BY date DESC 
               LIMIT ?""",
            (limit,)
        )
        rows = cursor.fetchall()
        return [{"date": row[0], "severity": row[1], "count": row[2]} for row in rows]
    except Exception as e:
        logger.error(f"Database error fetching timeline: {e}")
        return []
    finally:
        conn.close()


def get_events_by_module(module_name: str, limit: int = 100):
    """Get events filtered by module name with input validation."""
    # Validate and sanitize inputs
    module_name = validate_input(module_name, MAX_MODULE_LENGTH)
    if not module_name:
        module_name = "UNKNOWN"
    # Ensure limit is a positive integer
    limit = max(1, min(1000, int(limit) if limit else 100))
    
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            """SELECT id, event_type, module, severity, details, risk_score, created_at
               FROM security_events
               WHERE module = ?
               ORDER BY created_at DESC
               LIMIT ?""",
            (module_name, limit)
        )
        rows = cursor.fetchall()
        return [{"id": row[0], "event_type": row[1], "module": row[2], "severity": row[3], "details": row[4], "risk_score": row[5], "created_at": row[6]} for row in rows]
    except Exception as e:
        logger.error(f"Database error fetching events by module: {e}")
        return []
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully.")
