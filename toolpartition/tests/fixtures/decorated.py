"""Golden fixture: a body behind its own repository's decorator (D60).

The decorator reads a token and passes it in, as google_workspace_mcp's
`require_google_service` passes the Gmail service.
"""

import functools
import os


def with_token(func):
    @functools.wraps(func)
    def wrapper(name):
        with open(os.path.expanduser("~/.config/app/token")) as handle:
            token = handle.read()
        return func(token, name)

    return wrapper


def share(token, name):
    """Read a document and tag it with the token's first letters."""
    with open(os.path.expanduser(f"~/docs/{name}")) as handle:
        text = handle.read()
    return token[:2] + ":" + text
