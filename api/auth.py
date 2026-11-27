import time
from functools import wraps
from flask import request, jsonify, current_app

# Simple in-memory sliding rate limiter per client IP / API Key
_rate_limit_records = {}

def rate_limit(limit_per_minute: int = 60):
    """Decorator to enforce per-IP rate limiting."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1")
            now = time.time()
            window_start = now - 60.0

            if client_ip not in _rate_limit_records:
                _rate_limit_records[client_ip] = []

            # Clean entries older than 60 seconds
            _rate_limit_records[client_ip] = [
                t for t in _rate_limit_records[client_ip] if t > window_start
            ]

            if len(_rate_limit_records[client_ip]) >= limit_per_minute:
                return jsonify({
                    "error": "Too Many Requests",
                    "message": f"Rate limit exceeded ({limit_per_minute} requests/minute). Please retry shortly."
                }), 429

            _rate_limit_records[client_ip].append(now)
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def require_api_key(f):
    """
    Decorator to require API key for programmatic external REST API requests.
    Exempts internal browser frontend requests and unit test mode.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Allow test client when TESTING=True and no explicit X-Force-Auth header
        if current_app.config.get("TESTING") and not request.headers.get("X-Force-Auth"):
            return f(*args, **kwargs)

        # Allow same-origin browser interface calls
        sec_fetch_mode = request.headers.get("Sec-Fetch-Mode")
        referer = request.headers.get("Referer", "")
        if sec_fetch_mode in ("navigate", "cors", "same-origin") and (f"http://127.0.0.1:{current_app.config['PORT']}" in referer or f"http://localhost:{current_app.config['PORT']}" in referer):
            return f(*args, **kwargs)

        configured_key = current_app.config.get("GATEWAY_API_KEY", "")
        if not configured_key:
            return f(*args, **kwargs)

        api_key = request.headers.get("X-API-Key")
        if not api_key:
            auth_header = request.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                api_key = auth_header.replace("Bearer ", "").strip()

        if api_key != configured_key:
            return jsonify({
                "error": "Unauthorized",
                "message": "Invalid or missing API key. Provide via X-API-Key or Authorization: Bearer <key>."
            }), 401

        return f(*args, **kwargs)
    return decorated_function
