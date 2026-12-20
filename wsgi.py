"""WSGI entry point: gunicorn wsgi:app"""
from app import create_app

app = create_app()

if __name__ == "__main__":
    # VULN A9: development server bound to all interfaces.
    app.run(host="0.0.0.0", port=5000)
