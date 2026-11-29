import json
from typing import List, NamedTuple
from .load import InputError


class Entry(NamedTuple):
    number: int
    entry_id: str
    dialect: str
    sql: str


def escape(value: str) -> str:
    return value[:40].encode('unicode_escape').decode('ascii') + ('...' if len(value) > 40 else '')


def parse_entries(text: str) -> List[Entry]:
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    if not lines:
        raise InputError('input is empty')
    entries = []  # type: List[Entry]
    for number, line in enumerate(lines, 1):
        if line.endswith('\r'):
            line = line[:-1]
        try:
            obj = json.loads(line)
        except ValueError:
            raise InputError('entry %d: not a JSON object' % number)
        if not isinstance(obj, dict):
            raise InputError('entry %d: not a JSON object' % number)
        dialect = obj.get('dialect')
        if dialect not in ('postgres', 'mysql', 'mariadb'):
            raise InputError('entry %d: missing or unknown dialect' % number)
        sql = obj.get('sql')
        if not isinstance(sql, str):
            raise InputError('entry %d: missing sql' % number)
        entry_id = obj.get('id', '')
        if isinstance(entry_id, bool) or not isinstance(entry_id, (str, int)):
            raise InputError('entry %d: bad id' % number)
        entries.append(Entry(number, escape(str(entry_id)) or '-', dialect, sql))
    return entries
