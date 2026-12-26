"""Files that AI coding tools read and write: their settings, which often hold keys, and their instruction files,
which people fill with deploy steps, machine names and private notes and then publish with the project."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable

# Settings files of AI coding tools and of the MCP servers they start. Keys for those servers are pasted straight in.
SETTINGS_FILE = re.compile(
    r"(?i)(?:^|/)(?:\.?mcp\.json|mcp_config\.json|mcp[-_]settings\.json|cline_mcp_settings\.json|"
    r"claude_desktop_config\.json|\.claude/settings(?:\.local)?\.json|\.gemini/settings\.json|\.codex/config\.toml|"
    r"\.aider\.conf\.ya?ml|\.continue/config\.(?:json|ya?ml)|\.continue/(?:mcpServers|models)/[^/]+\.ya?ml|"
    r"opencode\.jsonc?|\.amazonq/(?:mcp|default)\.json|\.roo/mcp\.json|\.kiro/settings/mcp\.json|"
    r"\.goose/config\.ya?ml|goose/config\.ya?ml)$"
)

# Instruction files, and the tool each belongs to.
_INSTRUCTIONS: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(rf"(?:^|/)(?:{p})$"), tool) for p, tool in (
    (r"CLAUDE\.md|\.claude/(?:CLAUDE\.md|commands/.+\.md|agents/.+\.md|skills/.+/SKILL\.md)", "Claude Code"),
    (r"\.cursorrules|\.cursor/rules/.+\.mdc?", "Cursor"),
    (r"\.windsurfrules|\.windsurf/rules/.+\.md", "Windsurf"),
    (r"\.github/copilot-instructions\.md|\.github/instructions/.+\.instructions\.md|\.github/prompts/.+\.prompt\.md",
     "GitHub Copilot"),
    (r"GEMINI\.md|\.gemini/styleguide\.md", "Gemini"),
    (r"\.clinerules(?:/.+)?", "Cline"),
    (r"\.roo/rules(?:-[\w-]+)?/.+|\.roorules", "Roo Code"),
    (r"\.junie/guidelines\.md", "Junie"),
    (r"\.kiro/steering/.+\.md", "Kiro"),
    (r"AGENTS\.md", "an AGENTS.md agent (Codex and others)"),
))


def instruction_tool(rel_path: str) -> str | None:
    """The AI tool an instruction file is written for, or None."""
    path = rel_path.replace("\\", "/")
    for rx, tool in _INSTRUCTIONS:
        if rx.search(path):
            return tool
    return None


def is_settings_file(rel_path: str) -> bool:
    return SETTINGS_FILE.search(rel_path.replace("\\", "/")) is not None


def tools(paths: Iterable[str]) -> Counter[str]:
    """The AI coding tools a project's files show, counted by the number of files."""
    found: Counter[str] = Counter()
    for path in paths:
        if path and len(path) < 300 and (tool := instruction_tool(path)):
            found[tool] += 1
    return found


# The file says of itself that it should stay private. People write this at the top of notes they meant to keep on
# their own computer; a rule about other files ("never commit .env") does not count.
_SELF = r"(?<![\w/.-])(?:this\s+(?:file|document|doc|note|page)|these\s+(?:notes|instructions|files)|CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|HANDOFF\.md)"
PRIVATE_NOTE = re.compile(
    rf"(?i)\b{_SELF}[`'\"*]*(?:\s*(?:,|\band\b|&)\s*[`'\"*]*[\w./-]+[`'\"*]*){{0,5}}\s+(?:is|are|stays?|should\s+stay|must\s+stay|should\s+be|must\s+be|is\s+meant\s+to\s+(?:be|stay))\s+"
    r"(?:kept\s+)?(?:local[- ]only|local|private|confidential|internal[- ]only|not\s+(?:committed|public|published|shared|for\s+(?:publication|sharing|git))|"
    r"git[- ]?ignored|excluded\s+from\s+git|never\s+committed|out\s+of\s+(?:git|the\s+repo(?:sitory)?))\b"
    rf"|\b(?:never|do\s+not|don'?t|must\s+not)\s+(?:commit|push|publish|share)\s+{_SELF}"
    r"|^\s*(?:#+\s*|>\s*|\*\*|-\s+)?(?:local[- ]only|private|confidential)\s+notes?\b(?!\s+(?:about|on|for)\b)"
)


def private_note(line: str) -> re.Match[str] | None:
    """Where an instruction file says it is private, or None."""
    if len(line) > 2000:
        line = line[:2000]
    for m in PRIVATE_NOTE.finditer(line):
        before = line[:m.start()]
        if re.search(r"(?i)\bth(?:is|ese)\s", m.group(0)) and re.search(r"`[^`]+`|\S+\.[A-Za-z]{1,5}\b|\.env\b", before):
            continue  # "`actions.log` ... this file is local only": the sentence is about another file
        return m
    return None
