"""Quick connection test - run this to verify Oracle + Gemini are working."""
import os, sys
from dotenv import load_dotenv

def run_test():
    load_dotenv()

    print("=" * 50)
    print("  PROMPT INJECTION GATEWAY - CONNECTION TEST")
    print("=" * 50)

    # ── Oracle Test ────────────────────────────────────
    print("\n[1] Testing Oracle Database...")
    user     = os.getenv("ORACLE_USER", "")
    password = os.getenv("ORACLE_PASSWORD", "")
    host     = os.getenv("ORACLE_HOST", "localhost")
    port     = os.getenv("ORACLE_PORT", "1521")
    service  = os.getenv("ORACLE_SERVICE_NAME", "XE")
    thick    = os.getenv("ORACLE_THICK_MODE", "false").lower() == "true"

    print(f"    User:    {user}")
    print(f"    Host:    {host}:{port}/{service}")
    print(f"    Thick:   {thick}")

    try:
        import oracledb
        if thick:
            lib = os.path.join(os.path.dirname(__file__), "instantclient_19")
            try:
                oracledb.init_oracle_client(lib_dir=lib)
                print(f"    Instant Client loaded from: instantclient_19/")
            except Exception:
                pass

        conn = oracledb.connect(user=user, password=password,
                                dsn=f"{host}:{port}/{service}")
        cur = conn.cursor()
        cur.execute("SELECT banner FROM v$version WHERE ROWNUM = 1")
        row = cur.fetchone()
        print(f"\n    ✅ ORACLE CONNECTED!")
        print(f"    {row[0]}")
        conn.close()
    except Exception as e:
        print(f"\n    ❌ ORACLE ERROR: {e}")

    # ── Gemini Test ────────────────────────────────────
    print("\n[2] Testing Gemini API...")
    api_key = os.getenv("GEMINI_API_KEY", "")
    model   = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    print(f"    Key:   {api_key[:8]}{'*'*10} (hidden)")
    print(f"    Model: {model}")

    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model,
            contents="Say exactly: GEMINI_OK"
        )
        reply = response.text.strip()
        print(f"\n    ✅ GEMINI CONNECTED!")
        print(f"    Response: {reply}")
    except Exception as e:
        print(f"\n    ❌ GEMINI ERROR: {e}")

    print("\n" + "=" * 50)

if __name__ == "__main__":
    run_test()
