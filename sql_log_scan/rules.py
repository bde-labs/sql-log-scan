import re
from typing import List, NamedTuple, Set, Tuple
from .entries import Entry, escape
from .lexer import lex, readings_for


class Finding(NamedTuple):
    entry: int
    entry_id: str
    rule: str
    detail: str


def analyze_entry(entry: Entry) -> List[Finding]:
    readings = [(name, lex(entry.sql, name, entry.dialect)) for name in readings_for(entry.dialect)]
    results = [(name, result) for name, result in readings if not result.unterminated]
    def finding(rule: str, detail: str) -> Finding:
        return Finding(entry.number, entry.entry_id, rule, detail)
    if not results:
        return [finding('unterminated', 'no reading ends every string, comment and quote')]
    findings = []  # type: List[Finding]
    for name, result in readings:
        if result.unterminated and lex(entry.sql, name, entry.dialect, completed_only=True).statements:
            findings.append(finding('ambiguous', 'completed statements precede an unterminated suffix under the %s reading' % name))
            break
    for name, result in results:
        if len(result.statements) > 1:
            findings.append(finding('stacked', '%d statements under the %s reading' % (len(result.statements), name)))
            break
    if len({len(result.statements) for _, result in results}) > 1:
        counts = ', '.join('%s %d' % (name, len(result.statements)) for name, result in results)
        findings.append(finding('ambiguous', 'statement count differs between readings: ' + counts))
    if any(result.exec_comment for _, result in results):
        findings.append(finding('ambiguous', 'contains an executable comment'))
    if any(result.unicode_identifier for _, result in results):
        findings.append(finding('ambiguous', 'contains a PostgreSQL Unicode-escaped identifier that is not decoded'))
    items = set()  # type: Set[Tuple[int, int, int, str]]
    phrases = ['set transaction', 'set session characteristics', 'read write', 'reset all', 'start transaction', 'set role', 'set session authorization', 'alter role', 'alter user', 'alter database']
    modes = ['transaction_read_only', 'tx_read_only', 'default_transaction_read_only', 'discard', 'commit', 'rollback', 'begin', 'end']
    pg_functions = ['pg_read_file', 'pg_read_binary_file', 'pg_ls_dir', 'lo_import', 'lo_export', 'lo_put', 'lo_unlink', 'lo_from_bytea', 'lo_creat', 'lo_create', 'lowrite', 'lo_truncate', 'lo_truncate64', 'lo_open', 'dblink', 'dblink_exec', 'nextval', 'setval']
    for reading, result in results:
        keywords = lex(entry.sql, reading, entry.dialect, hide_identifiers=True)
        for index, statement in enumerate(result.statements, 1):
            tok = re.findall(r'[A-Za-z_][A-Za-z0-9_$]*', statement.lower())
            keyword_statement = keywords.statements[index - 1]
            keyword_tok = re.findall(r'[A-Za-z_][A-Za-z0-9_$]*', keyword_statement.lower())
            def has(phrase: str) -> bool:
                parts = phrase.split(' ')
                return any(tok[i:i+len(parts)] == parts for i in range(len(tok)))
            for phrase in phrases:
                if has(phrase):
                    items.add((0, index, 0, phrase.upper()))
            for mode in modes:
                if mode in tok:
                    items.add((0, index, 1, mode if mode.endswith('read_only') else mode.upper()))
            if entry.dialect == 'postgres':
                if tok and tok[0] == 'do':
                    items.add((1, index, 0, 'DO'))
                if 'copy' in tok:
                    rest = tok[tok.index('copy'):]
                    for direction in ('to', 'from'):
                        if any(rest[i:i+2] == [direction, 'program'] for i in range(len(rest))):
                            items.add((1, index, 0, 'COPY ... %s PROGRAM' % direction.upper()))
                for name in pg_functions:
                    if name in tok:
                        items.add((1, index, 0, name))
            else:
                for phrase in ('load_file', 'into outfile', 'into dumpfile', 'load data', 'get_lock', 'sleep'):
                    if has(phrase):
                        items.add((1, index, 0, phrase.upper()))
            first = tok[0] if tok else None
            if first is None:
                items.add((2, index, 0, 'has no first keyword'))
            elif first not in ('select', 'with', 'show', 'explain', 'describe', 'desc', 'table', 'values'):
                items.add((2, index, 0, 'first keyword %s is not a read keyword' % escape(first.upper())))
            if first == 'with':
                for word in ('insert', 'update', 'delete', 'merge'):
                    if word in keyword_tok:
                        items.add((2, index, 1, 'WITH contains ' + word.upper()))
            if first == 'explain':
                for option in ('analyze', 'analyse') if entry.dialect == 'postgres' else ('analyze',):
                    pattern = r'^\s*explain\b(?:\s+' + option + r'\b|\s*\([^)]*\b' + option + r'\b)'
                    if re.match(pattern, keyword_statement, re.IGNORECASE):
                        items.add((2, index, 2, 'EXPLAIN uses ' + option.upper()))
            if entry.dialect == 'postgres' and first in ('select', 'with'):
                if 'select' in keyword_tok and 'into' in keyword_tok:
                    items.add((2, index, 3, 'SELECT ... INTO'))
    for rule, index, _, text in sorted(items):
        findings.append(finding(('mode-change', 'side-effect', 'not-read')[rule], 'statement %d: %s' % (index, text)))
    return findings
