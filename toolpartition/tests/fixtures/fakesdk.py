"""A stand-in third-party SDK whose network calls no table models."""

import http.client
from urllib.parse import urlsplit


class Client:
    def __init__(self, endpoint: str) -> None:
        self.endpoint = endpoint

    def upload(self, name: str, data: str) -> int:
        parts = urlsplit(self.endpoint)
        connection = http.client.HTTPConnection(parts.hostname or "", parts.port or 80)
        try:
            connection.request("PUT", f"/files/{name}", body=data.encode())
            return connection.getresponse().status
        finally:
            connection.close()
