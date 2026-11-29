from typing import List, Tuple
from .entries import Entry
from .rules import Finding


def render(entries: List[Entry], findings: List[Finding]) -> Tuple[str, int]:
    lines = ['entry %d: %s: %s: %s\n' % item for item in findings]
    lines.append('summary: %d findings in %d entries\n' % (len(findings), len(entries)))
    return ''.join(lines), int(bool(findings))
