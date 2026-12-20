"""Development entry point: `python run.py`. In production use gunicorn (see README)."""
import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    # Debug mode is OFF unless explicitly enabled; never enable it in production.
    debug = os.environ.get("FLASK_DEBUG") == "1" and os.environ.get("APP_ENV") != "production"
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=debug)
