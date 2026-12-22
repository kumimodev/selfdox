"""`selfdox init`: write a private rules file describing what is yours."""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from .config import default_private_config_path
from .whoami import Identity, identity_overlay

_HEADER = """\
# selfdox private rules: YOUR real details, so they can be blocked everywhere.
# Keep this file out of every repository. It is loaded automatically from this location.
# Add more in the same format. Lists extend the built-in rules.
#
# Several identities (work, hobby, anonymous)? Name them and mixing them becomes an error:
#
# brand_separation:
#   brands:
#     my-blog:
#       display_name: "My Blog"
#       patterns: ['(?i)\\bmy-blog\\b']
#
# Things that must never appear as a commit author:
#
# git_identity:
#   blocked_patterns: ['(?i)my-old-handle']

"""


def write_private_rules(me: Identity, path: Path | None = None, *, force: bool = False) -> Path:
    """Write the overlay with owner-only permissions. Refuses to replace a file unless forced."""
    path = path or default_private_config_path()
    if path.exists() and not force:
        raise FileExistsError(str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.replace(path.with_suffix(".yaml.bak"))
    body = yaml.safe_dump(identity_overlay(me), sort_keys=False, allow_unicode=True, width=1000)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(_HEADER + body)
    return path
