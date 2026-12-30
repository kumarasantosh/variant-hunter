"""The same app as vulnerable_app, with the path check done correctly."""

from pathlib import Path
from urllib.parse import parse_qs


def create_app(base_dir):
    base = Path(base_dir).resolve()

    def app(environ, start_response):
        name = parse_qs(environ.get("QUERY_STRING", "")).get("name", [""])[0]
        path = (base / name).resolve()
        if not path.is_relative_to(base):
            start_response("403 Forbidden", [("Content-Type", "text/plain")])
            return [b"forbidden"]
        try:
            if environ["REQUEST_METHOD"] == "POST":
                size = int(environ.get("CONTENT_LENGTH") or 0)
                path.write_bytes(environ["wsgi.input"].read(size))
                body = b"saved"
            else:
                body = path.read_bytes()
        except OSError:
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"not found"]
        start_response("200 OK", [("Content-Type", "application/octet-stream")])
        return [body]

    return app
