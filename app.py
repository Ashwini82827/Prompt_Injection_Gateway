
import os
import sys
import logging
from flask import Flask, jsonify, render_template
from config import Config

from core.preprocessor import PromptPreprocessor
from core.detection_engine import DetectionEngine
from core.ai_analyzer import AISecurityAnalyzer
from core.risk_scorer import RiskScoringEngine
from core.policy_engine import PolicyEngine
from core.gemini_service import GeminiService
from core.oracle_db import OracleDatabaseManager
from core.file_analyzer import FileAnalyzer

from api.routes import api_bp
from web.routes import web_bp

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)

logger = logging.getLogger("GatewayApp")


def create_app():
    """Application factory for Prompt Injection Security Gateway."""

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static"
    )

    app.config.from_object(Config)

    # Create temporary upload directory
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)

    # 1. Initialize Oracle Database Manager
    oracle_db = OracleDatabaseManager(
        user=Config.ORACLE_USER,
        password=Config.ORACLE_PASSWORD,
        host=Config.ORACLE_HOST,
        port=Config.ORACLE_PORT,
        service_name=Config.ORACLE_SERVICE_NAME,
        dsn=Config.get_oracle_dsn()
    )

    is_testing = bool(
        os.environ.get("PYTEST_CURRENT_TEST")
        or "pytest" in sys.modules
    )

    if not is_testing:
        try:
            init_res = oracle_db.init_database()

            if init_res.get("success"):
                logger.info(
                    "Oracle Database schema successfully verified and initialized."
                )
            else:
                logger.warning(
                    "Oracle DB initial verification deferred: %s",
                    init_res.get("message")
                )

        except Exception as e:
            logger.warning(
                "Could not connect to Oracle DB at startup: %s",
                e
            )

    # 2. Initialize Gemini LLM Service
    gemini_service = GeminiService(
        api_key=Config.GEMINI_API_KEY,
        model=Config.GEMINI_MODEL
    )

    # 3. Initialize Security Preprocessor
    preprocessor = PromptPreprocessor(max_length=12000)

    # 4. Initialize Detection Engine
    detection_engine = DetectionEngine()

    # 5. Initialize AI Security Analyzer
    ai_analyzer = AISecurityAnalyzer(
        api_key=Config.GEMINI_API_KEY,
        model=Config.GEMINI_MODEL
    )

    # 6. Initialize Risk Scoring Engine
    risk_scorer = RiskScoringEngine(
        allow_max=Config.THRESHOLD_ALLOW_MAX,
        flag_max=Config.THRESHOLD_FLAG_MAX,
        block_min=Config.THRESHOLD_BLOCK_MIN
    )

    # 7. Initialize Policy Engine
    policy_engine = PolicyEngine(
        preprocessor=preprocessor,
        detection_engine=detection_engine,
        risk_scorer=risk_scorer,
        ai_analyzer=ai_analyzer,
        auto_approve_flagged=Config.AUTO_APPROVE_FLAGGED
    )

    # 8. Initialize File Analyzer
    file_analyzer = FileAnalyzer(
        max_text_chars=Config.MAX_EXTRACTED_TEXT_CHARS
    )

    logger.info("File Analyzer initialized successfully.")

    # Attach services to Flask application
    app.oracle_db = oracle_db
    app.gemini_service = gemini_service
    app.preprocessor = preprocessor
    app.detection_engine = detection_engine
    app.ai_analyzer = ai_analyzer
    app.risk_scorer = risk_scorer
    app.policy_engine = policy_engine
    app.file_analyzer = file_analyzer

    # Register Blueprints
    app.register_blueprint(api_bp)
    app.register_blueprint(web_bp)

    # Global Template Context Processor
    @app.context_processor
    def inject_system_status():

        oracle_status = app.oracle_db.test_connection()
        gemini_ready = bool(app.gemini_service.api_key)

        return {
            "oracle_connected": oracle_status.get("connected", False),
            "oracle_dsn": oracle_db.dsn,
            "oracle_version": oracle_status.get("version"),
            "gemini_ready": gemini_ready,
            "gemini_model": app.gemini_service.model,
            "gateway_port": Config.PORT
        }

    # Custom Error Handlers
    @app.errorhandler(404)
    def handle_not_found(e):
        return render_template(
            "base.html",
            error_title="404 - Page Not Found",
            error_message="The requested endpoint or page does not exist."
        ), 404

    @app.errorhandler(413)
    def handle_file_too_large(e):
        return jsonify({
            "success": False,
            "error": "Uploaded file exceeds the 16 MB size limit."
        }), 413

    @app.errorhandler(500)
    def handle_server_error(e):
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected error occurred in the gateway."
        }), 500

    return app


app = create_app()


if __name__ == "__main__":

    port = Config.PORT

    logger.info("=" * 65)
    logger.info("  PROMPT INJECTION SECURITY GATEWAY FOR AI APPLICATIONS")
    logger.info("  Server running at: http://127.0.0.1:%s", port)
    logger.info(
        "  Oracle DB Host: %s:%s/%s",
        Config.ORACLE_HOST,
        Config.ORACLE_PORT,
        Config.ORACLE_SERVICE_NAME
    )
    logger.info("  Gemini Model: %s", Config.GEMINI_MODEL)
    logger.info("  File Analyzer: ENABLED")
    logger.info("=" * 65)

    app.run(
        host="127.0.0.1",
        port=port,
        debug=Config.DEBUG
    )
