"""A tiny file-sharing web app. VULNERABLE ON PURPOSE: a test fixture, never deploy it."""

import os
from urllib.parse import parse_qs


def create_app(base_dir):
    def app(environ, start_response):
        name = parse_qs(environ.get("QUERY_STRING", "")).get("name", [""])[0]
        # BUG: the request controls the path and nothing keeps it inside base_dir.
        path = os.path.join(base_dir, name)
        try:
            if environ["REQUEST_METHOD"] == "POST":
                size = int(environ.get("CONTENT_LENGTH") or 0)
                with open(path, "wb") as file:
                    file.write(environ["wsgi.input"].read(size))
                body = b"saved"
            else:
                with open(path, "rb") as file:
                    body = file.read()
        except OSError:
            start_response("404 Not Found", [("Content-Type", "text/plain")])
            return [b"not found"]
        start_response("200 OK", [("Content-Type", "application/octet-stream")])
        return [body]

    return app


def call(function):
    """Runs a caller's function. Lets tests check that callbacks are not blamed on the package."""
    return function()
