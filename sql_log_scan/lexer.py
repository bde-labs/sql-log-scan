import re
from typing import List, NamedTuple

# PostgreSQL accepts high-bit bytes in unquoted identifiers and dollar tags.
DOLLAR_TAG = re.compile(r'\$(?:[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?\$')
IDENTIFIER_CHAR = re.compile(r'[A-Za-z0-9_$\x80-\U0010ffff]')

class Lexed(NamedTuple):
    statements: List[str]
    unterminated: bool
    exec_comment: bool
    unicode_identifier: bool


def readings_for(dialect: str) -> List[str]:
    return ['postgres', 'postgres-legacy'] if dialect == 'postgres' else ['default', 'no-backslash', 'ansi-quotes', 'ansi-quotes-no-backslash']


def lex(sql: str, reading: str, dialect: str = '', hide_identifiers: bool = False, completed_only: bool = False, function_identifiers: bool = False) -> Lexed:
    statements = []  # type: List[str]
    cur = []  # type: List[str]
    i = 0
    unterminated = False
    executable = False
    unicode_identifier = False
    postgres = reading in ('postgres', 'postgres-legacy')
    ansi_quotes = reading in ('ansi-quotes', 'ansi-quotes-no-backslash')
    mysql_backslash = reading not in ('no-backslash', 'ansi-quotes-no-backslash')
    length = len(sql)
    def close() -> None:
        statement = ''.join(cur).strip()
        if statement:
            statements.append(statement)
        cur.clear()
    while i < length:
        c = sql[i]
        if c == ';':
            close()
            i += 1
        elif c == "'" or (c == '"' and not postgres and not ansi_quotes):
            escapes = (reading == 'postgres-legacy' or (postgres and i > 0 and sql[i-1] in 'Ee' and (i < 2 or not IDENTIFIER_CHAR.fullmatch(sql[i-2]))) or (not postgres and mysql_backslash))
            cur.append(' ')
            i += 1
            ended = False
            while i < length:
                if escapes and sql[i] == '\\':
                    i += 2
                elif sql[i] == c:
                    if i + 1 < length and sql[i+1] == c:
                        i += 2
                    else:
                        i += 1
                        ended = True
                        break
                else:
                    i += 1
            if not ended:
                unterminated = True
                break
        elif (c == '"' and (postgres or ansi_quotes)) or (c == '`' and not postgres):
            if (postgres and c == '"' and i >= 2 and sql[i-2:i].lower() == 'u&'
                    and (i == 2 or not IDENTIFIER_CHAR.fullmatch(sql[i-3]))):
                unicode_identifier = True
            i += 1
            content = []  # type: List[str]
            ended = False
            while i < length:
                if sql[i] == c:
                    if i + 1 < length and sql[i+1] == c:
                        content.append(c)
                        i += 2
                    else:
                        i += 1
                        ended = True
                        break
                else:
                    content.append(sql[i])
                    i += 1
            identifier = ''.join(content)
            if hide_identifiers:
                identifier = '\0' if identifier.strip() else ''
            elif function_identifiers and identifier.strip() and not re.fullmatch(r'[a-z_][a-z0-9_$]*', identifier):
                identifier = '\0'
            cur.extend([' ', identifier, ' '])
            if not ended:
                unterminated = True
                break
        elif postgres and c == '$' and (i == 0 or not IDENTIFIER_CHAR.fullmatch(sql[i-1])) and DOLLAR_TAG.match(sql, i):
            tag = DOLLAR_TAG.match(sql, i).group(0)
            end = sql.find(tag, i + len(tag))
            cur.append(' ')
            if end < 0:
                unterminated = True
                break
            i = end + len(tag)
        elif (sql.startswith('--', i) and (postgres or i + 2 == length or ord(sql[i+2]) <= 32)) or (not postgres and c == '#'):
            end = sql.find('\n', i)
            if postgres:
                cr = sql.find('\r', i)
                if cr >= 0 and (end < 0 or cr < end):
                    end = cr
            cur.append(' ')
            i = length if end < 0 else end + 1
        elif sql.startswith('/*', i):
            if not postgres and (sql.startswith('/*!', i) or (dialect == 'mariadb' and sql.startswith('/*M!', i))):
                executable = True
            cur.append(' ')
            i += 2
            depth = 1
            while i < length and depth:
                if postgres and sql.startswith('/*', i):
                    depth += 1
                    i += 2
                elif sql.startswith('*/', i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth:
                unterminated = True
                break
        else:
            cur.append(c)
            i += 1
    if not unterminated or not completed_only:
        close()
    return Lexed(statements, unterminated, executable, unicode_identifier)
