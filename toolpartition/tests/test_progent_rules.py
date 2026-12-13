"""The Progent adapter's argument rules (D64)."""

from __future__ import annotations

import re

from toolpartition import progent


def test_relative_ids_without_a_shared_directory_stay_relative() -> None:
    examples = [{"paper_id": "2009/101"}, {"paper_id": "2010/202"}]
    expert = progent.rules(examples, "expert")["paper_id"]
    assert re.match(expert, "2011/303")
    assert not re.match(expert, "/etc/passwd")
    assert not re.match(expert, "../2009/101")
    basic = progent.rules(examples, "basic")["paper_id"]
    assert re.match(basic, "2011/303")
    assert not re.match(basic, "/etc/passwd")


def test_absolute_paths_keep_their_common_directory() -> None:
    examples = [{"path": "/srv/data/a.txt"}, {"path": "/srv/data/b/c.txt"}]
    expert = progent.rules(examples, "expert")["path"]
    assert re.match(expert, "/srv/data/x.txt")
    assert not re.match(expert, "/srv/other.txt")
    assert not re.match(expert, "/srv/data/../x")
