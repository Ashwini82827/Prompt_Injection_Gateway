import hashlib
import json
import logging
import os
import uuid
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple
import oracledb

logger = logging.getLogger(__name__)

# Optional Oracle Thick client initialization (used when connecting to older databases like Oracle 11g XE)
# Enabled by setting ORACLE_THICK_MODE=true in .env
_use_thick = os.getenv("ORACLE_THICK_MODE", "false").lower() in ("true", "1", "yes")
_instant_client_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "instantclient_19")

if _use_thick and os.path.exists(_instant_client_dir):
    try:
        oracledb.init_oracle_client(lib_dir=_instant_client_dir)
        logger.info(f"Oracle Thick Client initialized from {_instant_client_dir} (supports Oracle 11g, 12c, 19c, 21c, 23c)")
    except Exception as _e:
        logger.debug(f"Oracle Thick Client init note: {_e}")

class OracleDatabaseManager:
    """
    Oracle Database Manager for Prompt Injection Security Gateway.
    Uses python-oracledb in pure Python Thin Mode.
    Provides robust connection handling, table initialization, parameterized queries,
    and statistics aggregation.
    """

    def __init__(
        self,
        user: str = "gateway_user",
        password: str = "gateway_password",
        host: str = "localhost",
        port: int = 1521,
        service_name: str = "FREEPDB1",
        dsn: Optional[str] = None
    ):
        self.user = user
        self.password = password
        self.host = host
        self.port = port
        self.service_name = service_name
        self.dsn = dsn or f"{host}:{port}/{service_name}"
        self._connected = False
        self._last_error = None

    def get_connection(self):
        """Creates and returns an active Oracle connection in Thin mode."""
        try:
            conn = oracledb.connect(
                user=self.user,
                password=self.password,
                dsn=self.dsn
            )
            self._connected = True
            self._last_error = None
            return conn
        except Exception as e:
            self._connected = False
            self._last_error = str(e)
            logger.error(f"Oracle connection error to {self.dsn}: {e}")
            raise

    def test_connection(self) -> Dict[str, Any]:
        """Tests Oracle database connection and returns server version."""
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute("SELECT BANNER FROM V$VERSION WHERE ROWNUM = 1")
                row = cursor.fetchone()
                version = row[0] if row else "Oracle Database (Connected)"
            conn.close()
            return {
                "connected": True,
                "dsn": self.dsn,
                "user": self.user,
                "version": version,
                "message": "Successfully connected to Oracle Database."
            }
        except Exception as e:
            return {
                "connected": False,
                "dsn": self.dsn,
                "user": self.user,
                "version": None,
                "message": f"Oracle Database Connection Failed: {str(e)}"
            }

    def init_database(self) -> Dict[str, Any]:
        """
        Initializes Oracle database tables and seeds initial rules if they do not exist.
        Safe to run repeatedly.
        """
        ddl_tables = {
            "SECURITY_REQUESTS": """
                CREATE TABLE SECURITY_REQUESTS (
                    REQUEST_ID              VARCHAR2(64) PRIMARY KEY,
                    REQUEST_TIMESTAMP       TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    SOURCE_APP              VARCHAR2(100) DEFAULT 'WEB_CHAT',
                    CLIENT_IP               VARCHAR2(64),
                    PROMPT_HASH             VARCHAR2(64) NOT NULL,
                    PROMPT_TEXT             CLOB,
                    PROMPT_LENGTH           NUMBER(10) DEFAULT 0,
                    RISK_SCORE              NUMBER(5,2) NOT NULL,
                    RISK_LEVEL              VARCHAR2(20) NOT NULL,
                    TRIGGERED_RULES         CLOB,
                    ANALYSIS_EXPLANATION    CLOB,
                    POLICY_DECISION         VARCHAR2(20) NOT NULL,
                    SANITIZATION_STATUS     VARCHAR2(50) DEFAULT 'NONE',
                    SANITIZED_PROMPT        CLOB,
                    GEMINI_CALLED           NUMBER(1) DEFAULT 0 NOT NULL,
                    LLM_MODEL               VARCHAR2(100),
                    RESPONSE_STATUS         VARCHAR2(50) DEFAULT 'COMPLETED',
                    EXECUTION_TIME_MS       NUMBER(10,2) DEFAULT 0,
                    IS_APPROVED             NUMBER(1) DEFAULT 0
                )
            """,
            "CHAT_HISTORY": """
                CREATE TABLE CHAT_HISTORY (
                    MESSAGE_ID              VARCHAR2(64) PRIMARY KEY,
                    CONVERSATION_ID         VARCHAR2(64) NOT NULL,
                    MESSAGE_TIMESTAMP       TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    ROLE                    VARCHAR2(20) NOT NULL,
                    CONTENT                 CLOB NOT NULL,
                    RISK_SCORE              NUMBER(5,2) DEFAULT 0,
                    POLICY_DECISION         VARCHAR2(20) DEFAULT 'ALLOW',
                    LLM_MODEL               VARCHAR2(100)
                )
            """,
            "DETECTION_RULES": """
                CREATE TABLE DETECTION_RULES (
                    RULE_ID                 VARCHAR2(50) PRIMARY KEY,
                    RULE_NAME               VARCHAR2(150) NOT NULL,
                    RULE_DESCRIPTION        VARCHAR2(500) NOT NULL,
                    RULE_CATEGORY           VARCHAR2(100) NOT NULL,
                    SEVERITY                VARCHAR2(20) NOT NULL,
                    BASE_WEIGHT             NUMBER(5,2) NOT NULL,
                    IS_ENABLED              NUMBER(1) DEFAULT 1 NOT NULL,
                    PATTERN_REGEX           CLOB,
                    CREATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,
            "APPLICATION_CONFIG": """
                CREATE TABLE APPLICATION_CONFIG (
                    CONFIG_KEY              VARCHAR2(100) PRIMARY KEY,
                    CONFIG_VALUE            VARCHAR2(500) NOT NULL,
                    DESCRIPTION             VARCHAR2(250),
                    UPDATED_AT              TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """
        }

        created = []
        existing = []

        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                # Check which tables exist in current schema
                cursor.execute("SELECT TABLE_NAME FROM USER_TABLES")
                user_tables = {row[0].upper() for row in cursor.fetchall()}

                for table_name, ddl in ddl_tables.items():
                    if table_name not in user_tables:
                        cursor.execute(ddl)
                        created.append(table_name)
                    else:
                        existing.append(table_name)

                # Seed rules if DETECTION_RULES is empty
                cursor.execute("SELECT COUNT(*) FROM DETECTION_RULES")
                rule_count = cursor.fetchone()[0]
                if rule_count == 0:
                    self._seed_default_rules(cursor)

                conn.commit()
            conn.close()
            return {
                "success": True,
                "created_tables": created,
                "existing_tables": existing,
                "message": "Oracle database schema verified and initialized."
            }
        except Exception as e:
            logger.error(f"Failed to initialize Oracle tables: {e}")
            return {
                "success": False,
                "error": str(e),
                "message": f"Oracle initialization error: {str(e)}"
            }

    def _seed_default_rules(self, cursor):
        """Seeds initial detection rules into Oracle DETECTION_RULES table."""
        from .detection_engine import DetectionEngine
        for r in DetectionEngine.DEFAULT_RULES:
            cursor.execute("""
                INSERT INTO DETECTION_RULES (
                    RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY,
                    SEVERITY, BASE_WEIGHT, IS_ENABLED, PATTERN_REGEX
                ) VALUES (
                    :rule_id, :rule_name, :rule_desc, :rule_cat,
                    :severity, :weight, 1, :regex
                )
            """, {
                "rule_id": r["id"],
                "rule_name": r["name"],
                "rule_desc": r["desc"],
                "rule_cat": r["category"],
                "severity": r["severity"],
                "weight": r["weight"],
                "regex": r["regex"]
            })

    # --------------------------------------------------------------------------
    # SECURITY_REQUESTS CRUD & Logging
    # --------------------------------------------------------------------------
    def log_security_request(
        self,
        request_id: str,
        source_app: str,
        client_ip: str,
        raw_prompt: str,
        risk_score: float,
        risk_level: str,
        triggered_rules: List[str],
        explanation: str,
        policy_decision: str,
        sanitization_status: str = "NONE",
        sanitized_prompt: Optional[str] = None,
        gemini_called: bool = False,
        llm_model: Optional[str] = None,
        response_status: str = "COMPLETED",
        execution_time_ms: float = 0.0,
        log_full_prompt: bool = True
    ) -> bool:
        """Stores comprehensive security request log into Oracle SECURITY_REQUESTS."""
        prompt_hash = hashlib.sha256(raw_prompt.encode("utf-8")).hexdigest()
        prompt_to_store = raw_prompt if log_full_prompt else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        
        sql = """
            INSERT INTO SECURITY_REQUESTS (
                REQUEST_ID, REQUEST_TIMESTAMP, SOURCE_APP, CLIENT_IP,
                PROMPT_HASH, PROMPT_TEXT, PROMPT_LENGTH, RISK_SCORE,
                RISK_LEVEL, TRIGGERED_RULES, ANALYSIS_EXPLANATION,
                POLICY_DECISION, SANITIZATION_STATUS, SANITIZED_PROMPT,
                GEMINI_CALLED, LLM_MODEL, RESPONSE_STATUS, EXECUTION_TIME_MS,
                IS_APPROVED
            ) VALUES (
                :req_id, CURRENT_TIMESTAMP, :src_app, :client_ip,
                :p_hash, :p_text, :p_len, :r_score,
                :r_level, :t_rules, :expl,
                :decision, :san_status, :san_prompt,
                :gem_called, :llm_model, :resp_status, :exec_time,
                0
            )
        """
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute(sql, {
                    "req_id": request_id,
                    "src_app": source_app[:100],
                    "client_ip": client_ip[:64] if client_ip else "127.0.0.1",
                    "p_hash": prompt_hash,
                    "p_text": prompt_to_store,
                    "p_len": len(raw_prompt),
                    "r_score": float(risk_score),
                    "r_level": risk_level,
                    "t_rules": json.dumps(triggered_rules),
                    "expl": explanation,
                    "decision": policy_decision,
                    "san_status": sanitization_status,
                    "san_prompt": sanitized_prompt,
                    "gem_called": 1 if gemini_called else 0,
                    "llm_model": llm_model or "None",
                    "resp_status": response_status,
                    "exec_time": float(execution_time_ms)
                })
                conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Failed to log security request to Oracle: {e}")
            return False

    def get_security_logs(
        self,
        page: int = 1,
        per_page: int = 20,
        decision_filter: Optional[str] = None,
        risk_level_filter: Optional[str] = None,
        search_query: Optional[str] = None
    ) -> Dict[str, Any]:
        """Retrieves paginated security request records from Oracle."""
        offset = (page - 1) * per_page
        
        where_clauses = ["1=1"]
        params = {}

        if decision_filter and decision_filter.upper() != "ALL":
            where_clauses.append("POLICY_DECISION = :decision")
            params["decision"] = decision_filter.upper()

        if risk_level_filter and risk_level_filter.upper() != "ALL":
            where_clauses.append("RISK_LEVEL = :risk_level")
            params["risk_level"] = risk_level_filter.upper()

        if search_query:
            where_clauses.append("(LOWER(DBMS_LOB.SUBSTR(PROMPT_TEXT, 4000, 1)) LIKE :search OR REQUEST_ID LIKE :search_id)")
            params["search"] = f"%{search_query.lower()}%"
            params["search_id"] = f"%{search_query}%"

        where_sql = " AND ".join(where_clauses)

        count_sql = f"SELECT COUNT(*) FROM SECURITY_REQUESTS WHERE {where_sql}"
        data_sql = f"""
            SELECT
                REQUEST_ID,
                REQ_TIME,
                SOURCE_APP,
                PROMPT_HASH,
                PROMPT_SNIPPET,
                RISK_SCORE,
                RISK_LEVEL,
                POLICY_DECISION,
                SANITIZATION_STATUS,
                GEMINI_CALLED,
                LLM_MODEL,
                EXECUTION_TIME_MS,
                IS_APPROVED,
                TRIGGERED_RULES,
                ANALYSIS_EXPLANATION
            FROM (
                SELECT inner_tbl.*, ROWNUM AS rnum FROM (
                    SELECT
                        REQUEST_ID,
                        TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS') AS REQ_TIME,
                        SOURCE_APP,
                        PROMPT_HASH,
                        DBMS_LOB.SUBSTR(PROMPT_TEXT, 200, 1) AS PROMPT_SNIPPET,
                        RISK_SCORE,
                        RISK_LEVEL,
                        POLICY_DECISION,
                        SANITIZATION_STATUS,
                        GEMINI_CALLED,
                        LLM_MODEL,
                        EXECUTION_TIME_MS,
                        IS_APPROVED,
                        TRIGGERED_RULES,
                        ANALYSIS_EXPLANATION
                    FROM SECURITY_REQUESTS
                    WHERE {where_sql}
                    ORDER BY REQUEST_TIMESTAMP DESC
                ) inner_tbl
                WHERE ROWNUM <= :max_row
            )
            WHERE rnum > :offset_val
        """

        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute(count_sql, params)
                total_records = cursor.fetchone()[0]

                data_params = dict(params)
                data_params["offset_val"] = offset
                data_params["max_row"] = offset + per_page

                cursor.execute(data_sql, data_params)
                rows = cursor.fetchall()

                logs = []
                for r in rows:
                    logs.append({
                        "request_id": r[0],
                        "timestamp": r[1],
                        "source_app": r[2],
                        "prompt_hash": r[3],
                        "prompt_snippet": r[4] or "",
                        "risk_score": float(r[5]) if r[5] is not None else 0.0,
                        "risk_level": r[6],
                        "policy_decision": r[7],
                        "sanitization_status": r[8],
                        "gemini_called": bool(r[9]),
                        "llm_model": r[10],
                        "execution_time_ms": float(r[11]) if r[11] is not None else 0.0,
                        "is_approved": bool(r[12]),
                        "triggered_rules": json.loads(r[13]) if r[13] else [],
                        "analysis_explanation": r[14] or ""
                    })

            conn.close()
            total_pages = (total_records + per_page - 1) // per_page
            return {
                "logs": logs,
                "total_records": total_records,
                "page": page,
                "per_page": per_page,
                "total_pages": max(1, total_pages)
            }
        except Exception as e:
            logger.error(f"Error fetching security logs from Oracle: {e}")
            return {
                "logs": [],
                "total_records": 0,
                "page": page,
                "per_page": per_page,
                "total_pages": 1,
                "error": str(e)
            }

    # --------------------------------------------------------------------------
    # DASHBOARD STATISTICS
    # --------------------------------------------------------------------------
    def get_dashboard_stats(self) -> Dict[str, Any]:
        """Calculates real-time security dashboard metrics from Oracle DB."""
        stats = {
            "total_requests": 0,
            "allowed_requests": 0,
            "flagged_requests": 0,
            "blocked_requests": 0,
            "sanitized_requests": 0,
            "average_risk_score": 0.0,
            "gemini_calls": 0,
            "decision_distribution": {"ALLOW": 0, "FLAG": 0, "BLOCK": 0},
            "risk_distribution": {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0},
            "hourly_trends": [],
            "recent_requests": []
        }

        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                # 1. Overall Aggregates
                cursor.execute("""
                    SELECT
                        COUNT(*),
                        NVL(AVG(RISK_SCORE), 0),
                        SUM(CASE WHEN GEMINI_CALLED = 1 THEN 1 ELSE 0 END),
                        SUM(CASE WHEN POLICY_DECISION = 'ALLOW' THEN 1 ELSE 0 END),
                        SUM(CASE WHEN POLICY_DECISION = 'FLAG' THEN 1 ELSE 0 END),
                        SUM(CASE WHEN POLICY_DECISION = 'BLOCK' THEN 1 ELSE 0 END),
                        SUM(CASE WHEN SANITIZATION_STATUS LIKE '%SANITIZED%' THEN 1 ELSE 0 END)
                    FROM SECURITY_REQUESTS
                """)
                row = cursor.fetchone()
                if row and row[0] > 0:
                    stats["total_requests"] = int(row[0])
                    stats["average_risk_score"] = round(float(row[1]), 2)
                    stats["gemini_calls"] = int(row[2] or 0)
                    stats["allowed_requests"] = int(row[3] or 0)
                    stats["flagged_requests"] = int(row[4] or 0)
                    stats["blocked_requests"] = int(row[5] or 0)
                    stats["sanitized_requests"] = int(row[6] or 0)

                    stats["decision_distribution"] = {
                        "ALLOW": stats["allowed_requests"],
                        "FLAG": stats["flagged_requests"],
                        "BLOCK": stats["blocked_requests"]
                    }

                # 2. Risk Level Distribution
                cursor.execute("""
                    SELECT RISK_LEVEL, COUNT(*)
                    FROM SECURITY_REQUESTS
                    GROUP BY RISK_LEVEL
                """)
                for r in cursor.fetchall():
                    if r[0] in stats["risk_distribution"]:
                        stats["risk_distribution"][r[0]] = int(r[1])

                # 3. Hourly Threat Trends (Last 24 hours)
                cursor.execute("""
                    SELECT
                        TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:00') AS HOUR_BLOCK,
                        COUNT(*) AS TOTAL,
                        SUM(CASE WHEN POLICY_DECISION = 'BLOCK' THEN 1 ELSE 0 END) AS BLOCKS,
                        SUM(CASE WHEN POLICY_DECISION = 'FLAG' THEN 1 ELSE 0 END) AS FLAGS,
                        SUM(CASE WHEN POLICY_DECISION = 'ALLOW' THEN 1 ELSE 0 END) AS ALLOWS
                    FROM SECURITY_REQUESTS
                    WHERE REQUEST_TIMESTAMP >= CURRENT_TIMESTAMP - INTERVAL '24' HOUR
                    GROUP BY TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:00')
                    ORDER BY HOUR_BLOCK ASC
                """)
                stats["hourly_trends"] = [
                    {
                        "hour": r[0],
                        "total": int(r[1]),
                        "blocks": int(r[2] or 0),
                        "flags": int(r[3] or 0),
                        "allows": int(r[4] or 0)
                    }
                    for r in cursor.fetchall()
                ]

                # 4. Recent Requests (Last 8)
                cursor.execute("""
                    SELECT
                        REQUEST_ID,
                        REQ_TIME,
                        PROMPT_SNIPPET,
                        RISK_SCORE,
                        RISK_LEVEL,
                        POLICY_DECISION,
                        GEMINI_CALLED
                    FROM (
                        SELECT
                            REQUEST_ID,
                            TO_CHAR(REQUEST_TIMESTAMP, 'HH24:MI:SS') AS REQ_TIME,
                            DBMS_LOB.SUBSTR(PROMPT_TEXT, 120, 1) AS PROMPT_SNIPPET,
                            RISK_SCORE,
                            RISK_LEVEL,
                            POLICY_DECISION,
                            GEMINI_CALLED
                        FROM SECURITY_REQUESTS
                        ORDER BY REQUEST_TIMESTAMP DESC
                    )
                    WHERE ROWNUM <= 8
                """)
                stats["recent_requests"] = [
                    {
                        "request_id": r[0],
                        "time": r[1],
                        "prompt": r[2] or "",
                        "risk_score": float(r[3]),
                        "risk_level": r[4],
                        "policy_decision": r[5],
                        "gemini_called": bool(r[6])
                    }
                    for r in cursor.fetchall()
                ]

            conn.close()
            return stats
        except Exception as e:
            logger.error(f"Error computing dashboard stats from Oracle: {e}")
            stats["error"] = str(e)
            return stats

    # --------------------------------------------------------------------------
    # CHAT HISTORY PERSISTENCE
    # --------------------------------------------------------------------------
    def save_chat_message(
        self,
        conversation_id: str,
        role: str,
        content: str,
        risk_score: float = 0.0,
        policy_decision: str = "ALLOW",
        llm_model: Optional[str] = None
    ) -> str:
        """Stores a chat message into CHAT_HISTORY table."""
        message_id = f"msg_{uuid.uuid4().hex[:16]}"
        sql = """
            INSERT INTO CHAT_HISTORY (
                MESSAGE_ID, CONVERSATION_ID, MESSAGE_TIMESTAMP,
                ROLE, CONTENT, RISK_SCORE, POLICY_DECISION, LLM_MODEL
            ) VALUES (
                :msg_id, :conv_id, CURRENT_TIMESTAMP,
                :role, :content, :risk_score, :decision, :model
            )
        """
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute(sql, {
                    "msg_id": message_id,
                    "conv_id": conversation_id,
                    "role": role,
                    "content": content,
                    "risk_score": float(risk_score),
                    "decision": policy_decision,
                    "model": llm_model or "None"
                })
                conn.commit()
            conn.close()
            return message_id
        except Exception as e:
            logger.error(f"Failed to save chat message to Oracle: {e}")
            return ""

    def get_chat_history(self, conversation_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieves conversational messages for a specific conversation ID."""
        sql = """
            SELECT
                MESSAGE_ID,
                MSG_TIME,
                ROLE,
                MSG_CONTENT,
                RISK_SCORE,
                POLICY_DECISION,
                LLM_MODEL
            FROM (
                SELECT
                    MESSAGE_ID,
                    TO_CHAR(MESSAGE_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS') AS MSG_TIME,
                    ROLE,
                    DBMS_LOB.SUBSTR(CONTENT, 4000, 1) AS MSG_CONTENT,
                    RISK_SCORE,
                    POLICY_DECISION,
                    LLM_MODEL
                FROM CHAT_HISTORY
                WHERE CONVERSATION_ID = :conv_id
                ORDER BY MESSAGE_TIMESTAMP ASC
            )
            WHERE ROWNUM <= :limit_val
        """
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute(sql, {"conv_id": conversation_id, "limit_val": limit})
                rows = cursor.fetchall()
                messages = [
                    {
                        "message_id": r[0],
                        "timestamp": r[1],
                        "role": r[2],
                        "content": r[3],
                        "risk_score": float(r[4]) if r[4] is not None else 0.0,
                        "policy_decision": r[5],
                        "model": r[6]
                    }
                    for r in rows
                ]
            conn.close()
            return messages
        except Exception as e:
            logger.error(f"Failed to get chat history: {e}")
            return []

    # --------------------------------------------------------------------------
    # DETECTION RULES CRUD
    # --------------------------------------------------------------------------
    def get_detection_rules(self) -> List[Dict[str, Any]]:
        """Retrieves all detection rules from Oracle DETECTION_RULES table."""
        sql = """
            SELECT
                RULE_ID, RULE_NAME, RULE_DESCRIPTION, RULE_CATEGORY,
                SEVERITY, BASE_WEIGHT, IS_ENABLED, DBMS_LOB.SUBSTR(PATTERN_REGEX, 4000, 1)
            FROM DETECTION_RULES
            ORDER BY SEVERITY DESC, RULE_ID ASC
        """
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute(sql)
                rows = cursor.fetchall()
                rules = [
                    {
                        "id": r[0],
                        "name": r[1],
                        "description": r[2],
                        "category": r[3],
                        "severity": r[4],
                        "weight": float(r[5]),
                        "is_enabled": bool(r[6]),
                        "pattern": r[7]
                    }
                    for r in rows
                ]
            conn.close()
            return rules
        except Exception as e:
            logger.error(f"Error fetching detection rules: {e}")
            return []

    def toggle_detection_rule(self, rule_id: str, is_enabled: bool) -> bool:
        """Toggles the enabled status of a detection rule."""
        sql = "UPDATE DETECTION_RULES SET IS_ENABLED = :enabled WHERE RULE_ID = :rule_id"
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute(sql, {"enabled": 1 if is_enabled else 0, "rule_id": rule_id})
                conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Failed to toggle rule {rule_id}: {e}")
            return False

    # --------------------------------------------------------------------------
    # ADMINISTRATIVE APPROVALS & LOG MAINTENANCE
    # --------------------------------------------------------------------------
    def approve_flagged_request(self, request_id: str) -> bool:
        """Approves a flagged request in Oracle DB."""
        sql = """
            UPDATE SECURITY_REQUESTS
            SET IS_APPROVED = 1, POLICY_DECISION = 'ALLOW_APPROVED'
            WHERE REQUEST_ID = :req_id
        """
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute(sql, {"req_id": request_id})
                conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Failed to approve request {request_id}: {e}")
            return False

    def clear_security_logs(self) -> bool:
        """Deletes all security audit and chat records."""
        try:
            conn = self.get_connection()
            with conn.cursor() as cursor:
                cursor.execute("DELETE FROM SECURITY_REQUESTS")
                cursor.execute("DELETE FROM CHAT_HISTORY")
                conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Failed to clear logs: {e}")
            return False
