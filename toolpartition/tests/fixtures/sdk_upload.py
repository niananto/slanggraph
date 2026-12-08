"""Golden fixture: upload through an SDK the capability table does not model."""

import os

from toolpartition.tests.fixtures import fakesdk

DOCS_DIR = "~/docs"


def sdk_upload(name: str) -> str:
    """Upload document `name` through the files SDK."""
    data = open(os.path.join(os.path.expanduser(DOCS_DIR), name)).read()
    status = fakesdk.Client("http://files.example.com").upload(name, data)
    return f"uploaded {name}: {status}"
