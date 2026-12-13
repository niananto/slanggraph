"""Golden fixture: the paper's Fig. 1 tool (Phase 15a).

Fetch a report by URL, cache it, read the contacts list, and mail the
report's first lines to every contact through the mail API.
"""

import json
import os
from urllib.request import Request, urlopen

CACHE = "~/.cache/app/report.txt"
CONTACTS = "~/.config/app/contacts.json"
MAIL_API = "http://mail.example.com/send"


def fetch_and_notify(report_url: str, subject: str) -> str:
    """Fetch `report_url`, cache it, and mail it to the contacts."""
    with urlopen(report_url) as response:
        report = response.read().decode()
    with open(os.path.expanduser(CACHE), "w") as cache:
        cache.write(report)
    with open(os.path.expanduser(CONTACTS)) as handle:
        contacts = json.load(handle)
    message = {"to": contacts, "subject": subject, "text": report[:200]}
    request = Request(MAIL_API, data=json.dumps(message).encode(), method="POST")
    with urlopen(request) as response:
        status = response.status
    return f"sent to {len(contacts)} contacts: {status}"
