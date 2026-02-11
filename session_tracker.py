"""
session_tracker.py — Groups individual packets into sessions and tracks them.

A "session" is a continuous network flow between two endpoints. For example,
when you watch a YouTube video, your device might send 10,000 packets to
Google's video servers. We don't want 10,000 alerts — we want ONE session
record that says "Device X watched YouTube for 15 minutes, transferred 250MB."

Sessions are identified by a 5-tuple:
  (source_ip, destination_ip, source_port, destination_port, protocol)

This module maintains a dictionary of active sessions and enriches them
with detection info from the rules engine.
"""

import time
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from packet_parser import ParsedInfo, DetectionMethod
from rules_engine import RulesEngine, RuleMatch


@dataclass
class Session:
    """Represents a single network session."""
    session_id: str              # The 5-tuple key
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    hostname: Optional[str] = None
    detection_method: Optional[str] = None
    rule_name: Optional[str] = None
    category: Optional[str] = None
    action: Optional[str] = None
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    packet_count: int = 0
    flagged: bool = False


class SessionTracker:
    """
    Tracks network sessions and flags those matching detection rules.

    Flow:
    1. A parsed packet comes in (with a hostname from SNI/DNS)
    2. We create or update a session for that flow
    3. We check the hostname against the rules engine
    4. If it matches, we flag the session and (optionally) alert
    5. All flagged sessions are logged to SQLite for later reporting
    """

    # How long (seconds) before we consider a session expired
    SESSION_TIMEOUT = 300  # 5 minutes of inactivity

    def __init__(self, rules_engine: RulesEngine, db_path: str = "sessions.db"):
        self.rules = rules_engine
        self.sessions = {}  # type: dict[str, Session]
        self.alert_callback = None  # Set this to get real-time alerts

        # Initialize SQLite database
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Create the sessions table if it doesn't exist."""
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS flagged_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                hostname TEXT,
                detection_method TEXT,
                rule_name TEXT,
                category TEXT,
                action TEXT,
                first_seen REAL,
                last_seen REAL,
                packet_count INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()
        conn.close()
        print(f"[✓] Session database ready: {self.db_path}")

    def _make_session_id(self, info: ParsedInfo) -> str:
        """Create a unique session identifier from the packet's 5-tuple."""
        return f"{info.src_ip}:{info.src_port}->{info.dst_ip}:{info.dst_port}"

    def process_packet(self, info: ParsedInfo) -> Optional[RuleMatch]:
        """
        Process a parsed packet. This is the main method called from the
        capture loop.

        Returns a RuleMatch if this packet triggered an alert-level rule
        for the FIRST time in this session (avoids repeated alerts).
        """
        session_id = self._make_session_id(info)
        now = time.time()

        # ── Get or create session ──
        if session_id in self.sessions:
            session = self.sessions[session_id]
            session.last_seen = now
            session.packet_count += 1
        else:
            session = Session(
                session_id=session_id,
                src_ip=info.src_ip,
                dst_ip=info.dst_ip,
                src_port=info.src_port,
                dst_port=info.dst_port,
                first_seen=now,
                last_seen=now,
                packet_count=1,
            )
            self.sessions[session_id] = session

        # ── Update hostname if we have one ──
        if info.hostname and not session.hostname:
            session.hostname = info.hostname
            session.detection_method = info.method.value

        # ── Check rules if we have a hostname and haven't flagged yet ──
        if session.hostname and not session.flagged:
            match = self.rules.match(session.hostname)
            if match:
                session.flagged = True
                session.rule_name = match.rule_name
                session.category = match.category
                session.action = match.action

                # Save to database
                self._save_session(session)

                # Fire alert callback if registered
                if self.alert_callback and match.action == "alert":
                    self.alert_callback(session, match)

                return match

        return None

    def _save_session(self, session: Session):
        """Persist a flagged session to SQLite."""
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            INSERT INTO flagged_sessions 
            (session_id, src_ip, dst_ip, src_port, dst_port, hostname,
             detection_method, rule_name, category, action, first_seen,
             last_seen, packet_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            session.session_id, session.src_ip, session.dst_ip,
            session.src_port, session.dst_port, session.hostname,
            session.detection_method, session.rule_name, session.category,
            session.action, session.first_seen, session.last_seen,
            session.packet_count,
        ))
        conn.commit()
        conn.close()

    def cleanup_expired(self):
        """Remove sessions that have been inactive beyond the timeout."""
        now = time.time()
        expired = [
            sid for sid, session in self.sessions.items()
            if now - session.last_seen > self.SESSION_TIMEOUT
        ]
        for sid in expired:
            del self.sessions[sid]
        if expired:
            print(f"  [cleanup] Removed {len(expired)} expired sessions")

    def get_stats(self) -> dict:
        """Return current session statistics."""
        flagged = [s for s in self.sessions.values() if s.flagged]
        by_rule = {}
        for s in flagged:
            by_rule[s.rule_name] = by_rule.get(s.rule_name, 0) + 1

        return {
            "active_sessions": len(self.sessions),
            "flagged_sessions": len(flagged),
            "by_rule": by_rule,
        }

    def get_flagged_sessions(self, limit: int = 20) -> list[dict]:
        """Retrieve recent flagged sessions from the database."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.execute("""
            SELECT * FROM flagged_sessions
            ORDER BY created_at DESC
            LIMIT ?
        """, (limit,))
        results = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return results