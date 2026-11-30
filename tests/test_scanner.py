import io
import unittest
from typing import List, Tuple
from unittest.mock import patch
from sql_log_scan import cli
from sql_log_scan.entries import Entry, escape, parse_entries
from sql_log_scan.lexer import Lexed, lex, readings_for
from sql_log_scan.load import InputError, decode_text, read_text
from sql_log_scan.report import render
from sql_log_scan.rules import Finding, analyze_entry


class ScannerTests(unittest.TestCase):
    def details(self, sql: str, dialect: str = 'postgres', rule: str = '') -> str:
        return '\n'.join(f.detail for f in analyze_entry(Entry(1, '-', dialect, sql)) if not rule or f.rule == rule)

    def test_lex_table(self) -> None:
        rows = [
            ('postgres', "SELECT 'a;b'; SELECT 2", (['SELECT', 'SELECT 2'], False, False)),
            ('postgres', "SELECT 'it''s'", (['SELECT'], False, False)),
            ('postgres', "SELECT E'it\\'s'", (['SELECT E'], False, False)),
            ('postgres', "SELECT 'it\\'s'", (['SELECT  s'], True, False)),
            ('postgres', 'SELECT $a$ ; $a$; SELECT 2', (['SELECT', 'SELECT 2'], False, False)),
            ('postgres', 'SELECT 1 /* a /* b */ ; */; SELECT 2', (['SELECT 1', 'SELECT 2'], False, False)),
            ('postgres', 'SELECT "a;b" -- x; y', (['SELECT  a;b'], False, False)),
            ('postgres', "SELECT 'open", (['SELECT'], True, False)),
            ('postgres', 'SELECT 1 /* open', (['SELECT 1'], True, False)),
            ('postgres', 'SELECT $a$ open', (['SELECT'], True, False)),
            ('default', "SELECT 'it\\'s'", (['SELECT'], False, False)),
            ('no-backslash', "SELECT 'it\\'s'", (['SELECT  s'], True, False)),
            ('default', 'SELECT 1--1; SELECT 2', (['SELECT 1--1', 'SELECT 2'], False, False)),
            ('default', 'SELECT 1-- x; SELECT 2', (['SELECT 1'], False, False)),
            ('default', 'SELECT 1 # x; y\nSELECT 2', (['SELECT 1  SELECT 2'], False, False)),
            ('default', 'SELECT `a;b`; SELECT 2', (['SELECT  a;b', 'SELECT 2'], False, False)),
            ('default', 'SELECT "a;b"; SELECT 2', (['SELECT', 'SELECT 2'], False, False)),
            ('ansi-quotes', 'SELECT "a;b"; SELECT 2', (['SELECT  a;b', 'SELECT 2'], False, False)),
            ('default', 'SELECT 1 /*! ; */', (['SELECT 1'], False, True)),
            ('default', 'SELECT 1 /* a /* b */ ; */', (['SELECT 1', '*/'], False, False)),
        ]
        for reading, sql, expected in rows:
            with self.subTest(reading=reading, sql=sql):
                self.assertEqual(lex(sql, reading), expected + (False,))

    def test_postgres_unicode_identifiers_are_ambiguous(self) -> None:
        for sql in (r'''SELECT U&"pg\005fread\005ffile"('/tmp/x')''',
                    r'''SELECT U&"safe"''', r'''SELECT u&"pg!005fread!005ffile" UESCAPE '!' '''):
            with self.subTest(sql=sql):
                self.assertIn('Unicode-escaped identifier', self.details(sql, 'postgres', 'ambiguous'))
        self.assertEqual(self.details('SELECT 1 -- U&"safe"', 'postgres', 'ambiguous'), '')
        self.assertEqual(self.details('SELECT \'U&"safe"\'', 'postgres', 'ambiguous'), '')

    def test_read_bom_removed(self) -> None:
        self.assertEqual(read_text('x', lambda p, n: b'\xef\xbb\xbfabc'), 'abc')
    def test_read_not_utf8_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'input is not valid UTF-8'):
            decode_text(b'\xff')
    def test_read_exactly_8388608_bytes_ok(self) -> None:
        self.assertEqual(len(decode_text(b'a' * 8388608)), 8388608)
    def test_read_8388609_bytes_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'input is too large'):
            read_text('x', lambda p, n: b'a' * n)
    def test_read_oserror_raises(self) -> None:
        def fail(path: str, size: int) -> bytes:
            raise OSError()
        with self.assertRaisesRegex(InputError, 'cannot read input'):
            read_text('x', fail)
    def test_parse_ok(self) -> None:
        self.assertEqual(parse_entries('{"dialect":"mysql","sql":"SELECT 1","id":"a"}'), [Entry(1, 'a', 'mysql', 'SELECT 1')])
    def test_parse_empty_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'input is empty'):
            parse_entries('')
    def test_parse_not_json_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'not a JSON object'):
            parse_entries('no')
    def test_parse_not_object_raises(self) -> None:
        for text in ('[]', '"abc"', '2'):
            with self.assertRaisesRegex(InputError, 'not a JSON object'):
                parse_entries(text)
    def test_parse_blank_middle_line_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'entry 2: not a JSON object'):
            parse_entries('{"dialect":"mysql","sql":""}\n\n{}')
    def test_parse_unknown_dialect_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'missing or unknown dialect'):
            parse_entries('{"dialect":"other"}')
    def test_parse_missing_dialect_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'missing or unknown dialect'):
            parse_entries('{}')
    def test_parse_missing_sql_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'missing sql'):
            parse_entries('{"dialect":"mysql"}')
    def test_parse_sql_not_string_raises(self) -> None:
        with self.assertRaisesRegex(InputError, 'missing sql'):
            parse_entries('{"dialect":"mysql","sql":3}')
    def test_parse_bad_id_raises(self) -> None:
        for value in ('[]', 'true', '1.2'):
            with self.assertRaisesRegex(InputError, 'bad id'):
                parse_entries('{"dialect":"mysql","sql":"","id":' + value + '}')
    def test_parse_id_int_ok(self) -> None:
        self.assertEqual(parse_entries('{"dialect":"mysql","sql":"","id":9}')[0].entry_id, '9')
    def test_parse_id_absent_is_dash(self) -> None:
        self.assertEqual(parse_entries('{"dialect":"mysql","sql":""}')[0].entry_id, '-')
    def test_parse_id_empty_is_dash(self) -> None:
        self.assertEqual(parse_entries('{"dialect":"mysql","sql":"","id":""}')[0].entry_id, '-')
    def test_parse_id_escaped_and_cut(self) -> None:
        self.assertEqual(escape('\n' + 'a' * 40), '\\n' + 'a' * 39 + '...')
    def test_parse_error_names_the_entry_number(self) -> None:
        with self.assertRaisesRegex(InputError, 'entry 2:'):
            parse_entries('{"dialect":"mysql","sql":""}\n{}')
    def test_parse_crlf_ok(self) -> None:
        self.assertEqual(len(parse_entries('{"dialect":"mysql","sql":""}\r\n')), 1)
    def test_parse_unicode_line_separator_in_sql_not_a_line_break(self) -> None:
        self.assertEqual(parse_entries('{"dialect":"mysql","sql":"a\u2028b"}')[0].sql, 'a\u2028b')
    def test_parse_extra_keys_ignored(self) -> None:
        self.assertEqual(len(parse_entries('{"dialect":"mysql","sql":"","extra":1}')), 1)
    def test_lex_readings_for_each_dialect(self) -> None:
        self.assertEqual(readings_for('postgres'), ['postgres', 'postgres-legacy'])
        for dialect in ('mysql', 'mariadb'):
            self.assertEqual(readings_for(dialect), ['default', 'no-backslash', 'ansi-quotes', 'ansi-quotes-no-backslash'])
    def test_lex_unterminated_string_comment_identifier_dollar(self) -> None:
        for sql in ("SELECT '", 'SELECT /*', 'SELECT "', 'SELECT $$'):
            self.assertTrue(lex(sql, 'postgres').unterminated)
    def test_lex_empty_statements_dropped(self) -> None:
        self.assertEqual(lex('; SELECT 1;;', 'postgres').statements, ['SELECT 1'])
    def test_unterminated_every_reading(self) -> None:
        self.assertEqual([f.rule for f in analyze_entry(Entry(1, '-', 'mysql', "SELECT 'open"))], ['unterminated'])
    def test_unterminated_has_no_other_findings(self) -> None:
        self.assertEqual(len(analyze_entry(Entry(1, '-', 'postgres', "DROP x; SELECT '"))), 1)
    def test_unterminated_reading_dropped_when_another_terminates(self) -> None:
        self.assertEqual(analyze_entry(Entry(1, '-', 'mysql', "SELECT 'it\\'s'")), [])
    def test_unterminated_mode_does_not_hide_completed_writes(self) -> None:
        sql = "SELECT '\\'; DROP TABLE t;'"
        self.assertIn('ambiguous', [f.rule for f in analyze_entry(Entry(1, '-', 'mysql', sql))])
    def test_unterminated_mode_with_completed_statement_is_not_clean(self) -> None:
        sql = "SELECT '\\'; SELECT 2;'"
        self.assertIn('ambiguous', [f.rule for f in analyze_entry(Entry(1, '-', 'mysql', sql))])
    def test_parameter_scanning_does_not_slice_sql_suffixes(self) -> None:
        class NoSuffixCopies(str):
            def __getitem__(self, index):
                if isinstance(index, slice) and index.stop is None:
                    raise AssertionError('lexer copied the remaining SQL')
                return super().__getitem__(index)
        result = lex(NoSuffixCopies('SELECT ' + '$1, ' * 5000 + '$tag$body$tag$'), 'postgres')
        self.assertFalse(result.unterminated)
    def test_findings_order_within_entry(self) -> None:
        findings = analyze_entry(Entry(1, '-', 'postgres', 'SELECT 1; SET TRANSACTION READ WRITE'))
        self.assertEqual([f.rule for f in findings], ['stacked', 'mode-change', 'mode-change', 'not-read'])
    def test_findings_deduplicated_across_readings(self) -> None:
        self.assertEqual(len(analyze_entry(Entry(1, '-', 'mysql', 'DROP x'))), 1)
    def test_render_no_findings(self) -> None:
        self.assertEqual(render([], []), ('summary: 0 findings in 0 entries\n', 0))
    def test_render_lines_and_summary(self) -> None:
        self.assertEqual(render([Entry(1, 'x', 'mysql', 'x')], [Finding(1, 'x', 'stacked', 'detail')]), ('entry 1: x: stacked: detail\nsummary: 1 findings in 1 entries\n', 1))
    def test_render_never_prints_sql(self) -> None:
        self.assertNotIn('private_sql', render([Entry(1, '-', 'postgres', 'private_sql')], [Finding(1, '-', 'x', 'detail')])[0])
    def run_cli(self, args: List[str], data: bytes = b'') -> Tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        code = cli.main(args, stdout, stderr, io.BytesIO(data))
        return code, stdout.getvalue(), stderr.getvalue()
    def test_cli_clean_exit_0(self) -> None:
        self.assertEqual(self.run_cli(['samples/clean.jsonl']), (0, 'summary: 0 findings in 9 entries\n', ''))
    def test_cli_bad_exit_1(self) -> None:
        code, output, error = self.run_cli(['samples/bad.jsonl'])
        self.assertEqual(code, 1)
        self.assertEqual(error, '')
        self.assertEqual(output, BAD_OUTPUT)
    def test_cli_stdin_dash(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'{"dialect":"mysql","sql":"SELECT 1"}'), (0, 'summary: 0 findings in 1 entries\n', ''))
    def test_cli_no_file(self) -> None:
        self.assertEqual(self.run_cli([]), (2, '', 'error: expected one FILE argument\n'))
    def test_cli_two_files(self) -> None:
        self.assertEqual(self.run_cli(['a', 'b']), (2, '', 'error: expected one FILE argument\n'))
    def test_cli_unknown_option(self) -> None:
        self.assertEqual(self.run_cli(['--bad']), (2, '', 'error: unknown option\n'))
    def test_cli_missing_file(self) -> None:
        self.assertEqual(self.run_cli(['samples/no-such-file']), (2, '', 'error: cannot read input\n'))
    def test_cli_bad_entry_exit_2(self) -> None:
        with patch('sql_log_scan.cli.read_text', return_value='{}'):
            self.assertEqual(self.run_cli(['x']), (2, '', 'error: entry 1: missing or unknown dialect\n'))
    def test_cli_empty_stdout_on_error(self) -> None:
        self.assertEqual(self.run_cli(['-'], b'\xff')[1], '')


BAD_OUTPUT = '''entry 1: b1: stacked: 2 statements under the default reading
entry 1: b1: ambiguous: statement count differs between readings: default 2, no-backslash 1, ansi-quotes 2, ansi-quotes-no-backslash 1
entry 1: b1: not-read: statement 2: first keyword DROP is not a read keyword
entry 2: b2: stacked: 2 statements under the default reading
entry 2: b2: not-read: statement 2: first keyword DROP is not a read keyword
entry 3: b3: not-read: statement 1: first keyword DELETE is not a read keyword
entry 4: b4: stacked: 2 statements under the postgres reading
entry 4: b4: mode-change: statement 2: READ WRITE
entry 4: b4: mode-change: statement 2: SET SESSION CHARACTERISTICS
entry 4: b4: not-read: statement 2: first keyword SET is not a read keyword
entry 5: b5: stacked: 3 statements under the default reading
entry 5: b5: mode-change: statement 1: transaction_read_only
entry 5: b5: mode-change: statement 2: COMMIT
entry 5: b5: not-read: statement 1: first keyword SET is not a read keyword
entry 5: b5: not-read: statement 2: first keyword COMMIT is not a read keyword
entry 5: b5: not-read: statement 3: first keyword DROP is not a read keyword
entry 6: b6: stacked: 2 statements under the postgres reading
entry 6: b6: not-read: statement 2: first keyword DROP is not a read keyword
entry 7: b7: side-effect: statement 1: COPY ... TO PROGRAM
entry 7: b7: not-read: statement 1: first keyword COPY is not a read keyword
entry 8: b8: side-effect: statement 1: nextval
entry 8: b8: side-effect: statement 1: pg_read_file
entry 9: b9: side-effect: statement 1: INTO OUTFILE
entry 9: b9: side-effect: statement 1: LOAD_FILE
entry 10: b10: side-effect: statement 1: GET_LOCK
entry 10: b10: side-effect: statement 1: SLEEP
entry 11: b11: not-read: statement 1: WITH contains DELETE
entry 12: b12: not-read: statement 1: EXPLAIN uses ANALYZE
entry 13: b13: not-read: statement 1: SELECT ... INTO
entry 14: b14: unterminated: no reading ends every string, comment and quote
entry 15: b15: ambiguous: contains an executable comment
entry 16: b16: side-effect: statement 1: pg_read_file
entry 17: b17: mode-change: statement 1: END
summary: 33 findings in 17 entries
'''


class RuleTests(ScannerTests):
    def test_lex_postgres_plain_string_has_no_backslash_escape(self) -> None:
        self.assertTrue(lex("SELECT 'it\\'s'", 'postgres').unterminated)
    def test_lex_postgres_e_string_backslash_escape(self) -> None:
        self.assertFalse(lex("SELECT E'it\\'s'", 'postgres').unterminated)
    def test_lex_postgres_e_after_identifier_char_is_not_e_string(self) -> None:
        self.assertTrue(lex("SELECT aE'it\\'s'", 'postgres').unterminated)
    def test_lex_postgres_dollar_quote_tag(self) -> None:
        self.assertEqual(lex('SELECT $x$a;b$x$', 'postgres').statements, ['SELECT'])
    def test_lex_postgres_dollar_after_identifier_char_is_not_a_quote(self) -> None:
        self.assertEqual(len(lex('SELECT a$x$; SELECT 2', 'postgres').statements), 2)
    def test_postgres_unicode_identifier_does_not_hide_write(self) -> None:
        for name in ('é', '表', '𐐀', 'é9'):
            sql = 'SELECT 1 AS ' + name + '$$; DROP TABLE victims; -- $$'
            with self.subTest(name=name):
                self.assertIn('DROP', self.details(sql, rule='not-read'))

    def test_postgres_unicode_dollar_tag_keeps_string_opaque(self) -> None:
        self.assertEqual(lex('SELECT $é_2$DROP TABLE victims; $é_2$; SELECT 2', 'postgres').statements, ['SELECT', 'SELECT 2'])

    def test_control_functions_require_call_context(self) -> None:
        for sql in ('SELECT pg_notify FROM audit_log', 'SELECT "set_config" FROM settings',
                    'SELECT 1 AS pg_cancel_backend', 'SELECT "x pg_notify"(1)',
                    'SELECT épg_notify(1)', 'SELECT pg_notify_extra(1)', 'SELECT "PG_NOTIFY"(1)',
                    'SELECT ſet_config(1)', 'SELECT pg_advısory_lock(1)',
                    'WITH RECURSIVE pg_notify(x) AS (SELECT 1) SELECT * FROM pg_notify',
                    'WITH a AS (SELECT 1), pg_notify(x) AS (SELECT 1) SELECT * FROM pg_notify',
                    'WITH pg_notify(x) AS (SELECT 1) SELECT * FROM pg_notify',
                    'SELECT * FROM (VALUES (1)) AS pg_notify(x)',
                    "SELECT 'pg_notify(1)'", 'SELECT 1 -- pg_notify(1)'):
            with self.subTest(sql=sql):
                self.assertEqual(self.details(sql, rule='side-effect'), '')
        for sql in ('SELECT pg_notify(1)', 'SELECT pg_catalog."pg_notify" (1)',
                    'SELECT pg_notify /* comment */ (1)', 'SELECT PG_NOTIFY(1)',
                    '" "; SELECT pg_notify(1)'):
            with self.subTest(sql=sql):
                self.assertIn('pg_notify', self.details(sql, rule='side-effect'))

    def test_many_control_named_aliases(self) -> None:
        self.assertEqual(self.details('SELECT ' + ', '.join('1 AS pg_notify(x)' for _ in range(4000)), rule='side-effect'), '')

    def test_many_control_calls(self) -> None:
        text = 'SELECT ' + ', '.join('pg_notify(1)' for _ in range(20000))
        self.assertIn('pg_notify', self.details(text, rule='side-effect'))

    def test_postgres_unicode_identifier_before_e_is_not_escape_string(self) -> None:
        self.assertTrue(lex("SELECT éE'it\\'s'", 'postgres').unterminated)

    def test_lex_postgres_nested_comment(self) -> None:
        self.assertEqual(lex('SELECT 1 /* a /* b */ ; */; SELECT 2', 'postgres').statements, ['SELECT 1', 'SELECT 2'])
    def test_lex_postgres_double_dash_without_space_is_comment(self) -> None:
        self.assertEqual(lex('SELECT 1--1; DROP x', 'postgres').statements, ['SELECT 1'])
    def test_lex_mysql_double_dash_needs_space(self) -> None:
        self.assertEqual(len(lex('SELECT 1--1; DROP x', 'default').statements), 2)
    def test_lex_mysql_double_dash_at_end_is_comment(self) -> None:
        self.assertEqual(lex('SELECT 1--', 'default').statements, ['SELECT 1'])
    def test_lex_mysql_hash_comment(self) -> None:
        self.assertEqual(lex('SELECT 1 #; DROP x', 'default').statements, ['SELECT 1'])
    def test_lex_mysql_backtick_identifier(self) -> None:
        self.assertEqual(lex('SELECT `a;b`', 'default').statements, ['SELECT  a;b'])
    def test_mysql_backslash_is_literal_in_quoted_identifier(self) -> None:
        sql = 'SELECT `x\\` /* `; DROP TABLE test; -- */'
        for dialect in ('mysql', 'mariadb'):
            with self.subTest(dialect=dialect):
                self.assertEqual(analyze_entry(Entry(1, '-', dialect, sql)), [])
    def test_mysql_ansi_no_backslash_combination_detects_quoted_function(self) -> None:
        sql = '''SELECT '\\', "SLEEP"(5)'''
        for dialect in ('mysql', 'mariadb'):
            with self.subTest(dialect=dialect):
                self.assertIn('SLEEP', self.details(sql, dialect, 'side-effect'))
    def test_lex_mysql_default_double_quote_is_string(self) -> None:
        self.assertEqual(lex('SELECT "a;b"', 'default').statements, ['SELECT'])
    def test_lex_mysql_ansi_double_quote_is_identifier(self) -> None:
        self.assertEqual(lex('SELECT "a;b"', 'ansi-quotes').statements, ['SELECT  a;b'])
    def test_lex_mysql_block_comment_does_not_nest(self) -> None:
        self.assertEqual(lex('SELECT 1 /* a /* b */ ; */', 'default').statements, ['SELECT 1', '*/'])
    def test_lex_mysql_executable_comment_flag(self) -> None:
        self.assertTrue(lex('SELECT 1 /*! x */', 'default').exec_comment)
    def test_lex_doubled_quote_is_literal(self) -> None:
        self.assertFalse(lex("SELECT 'it''s'", 'postgres').unterminated)
    def test_lex_semicolon_in_string_does_not_split(self) -> None:
        self.assertEqual(len(lex("SELECT 'a;b'", 'postgres').statements), 1)
    def test_stacked_two_statements(self) -> None:
        self.assertIn('2 statements', self.details('SELECT 1; SELECT 2', rule='stacked'))
    def test_stacked_trailing_semicolon_is_one_statement(self) -> None:
        self.assertEqual(self.details('SELECT 1;', rule='stacked'), '')
    def test_stacked_reports_first_reading_only(self) -> None:
        self.assertEqual(self.details('SELECT 1; SELECT 2', 'mysql', 'stacked'), '2 statements under the default reading')
    def test_ambiguous_counts_differ(self) -> None:
        self.assertIn('count differs', self.details("SELECT '\\'' ; DROP x; -- '", 'mysql', 'ambiguous'))
    def test_ambiguous_executable_comment(self) -> None:
        self.assertIn('executable comment', self.details('SELECT 1 /*! x */', 'mysql', 'ambiguous'))
    def test_ambiguous_not_for_postgres_comment(self) -> None:
        self.assertEqual(self.details('SELECT 1 /*! x */', rule='ambiguous'), '')
    def test_dbhub_backslash_quote_payload(self) -> None:
        self.assertIn('DROP', self.details("SELECT '\\'' ; DROP x; -- '", 'mysql', 'not-read'))
    def test_postgres_legacy_backslash_quote_payload(self) -> None:
        sql = "SELECT '\\''; DROP TABLE t; -- '"
        self.assertIn('DROP', self.details(sql, 'postgres', 'not-read'))
        self.assertIn('postgres-legacy', self.details(sql, 'postgres', 'stacked'))
        self.assertIn('count differs', self.details(sql, 'postgres', 'ambiguous'))
    def test_postgres_legacy_preserves_identifier_and_comment_rules(self) -> None:
        sql = 'SELECT "a;b" /* a /* nested */ b */ -- comment\r; SELECT 2'
        self.assertEqual(lex(sql, 'postgres-legacy').statements, ['SELECT  a;b', 'SELECT 2'])
    def test_postgres_legacy_escape_string(self) -> None:
        self.assertFalse(lex("SELECT E'it\\'s'", 'postgres-legacy').unterminated)
        self.assertFalse(lex("SELECT 'it\\'s'", 'postgres-legacy').unterminated)
    def test_dbhub_double_dash_payload(self) -> None:
        self.assertIn('DROP', self.details('SELECT 1--1; DROP x', 'mysql', 'not-read'))
    def test_pgedge_leading_comment_write(self) -> None:
        self.assertIn('DELETE', self.details('/* note */ DELETE FROM x', rule='not-read'))
    def test_dollar_quote_tag_in_value(self) -> None:
        self.assertIn('DROP', self.details("SELECT '$$'; DROP x; --$$", rule='not-read'))
    def test_mode_change_payload_stacked(self) -> None:
        text = self.details('SET SESSION transaction_read_only = 0; COMMIT; DROP TABLE x', 'mysql')
        self.assertIn('transaction_read_only', text)
        self.assertIn('COMMIT', text)
    def test_harmless_backslash_read_no_finding(self) -> None:
        self.assertEqual(analyze_entry(Entry(1, '-', 'mysql', "SELECT 'it\\'s'")), [])
    def test_mode_commit_rollback_begin_start_transaction(self) -> None:
        for word in ('COMMIT', 'ROLLBACK', 'BEGIN', 'START TRANSACTION'):
            self.assertIn(word, self.details(word, rule='mode-change'))
    def test_mode_set_role_and_authorization(self) -> None:
        for word in ('SET ROLE', 'SET SESSION AUTHORIZATION'):
            self.assertIn(word, self.details(word, rule='mode-change'))
    def test_mode_alter_role_user_database(self) -> None:
        for word in ('ALTER ROLE', 'ALTER USER', 'ALTER DATABASE'):
            self.assertIn(word, self.details(word, rule='mode-change'))
    def test_mode_whole_tokens_only(self) -> None:
        self.assertEqual(self.details('SELECT commitment', rule='mode-change'), '')
    def test_mode_case_insensitive(self) -> None:
        self.assertIn('COMMIT', self.details('commit', rule='mode-change'))
    def test_mode_in_string_or_comment_ignored(self) -> None:
        self.assertEqual(self.details("SELECT 'commit' /* begin */", rule='mode-change'), '')
    def test_mode_quoted_identifier_counts(self) -> None:
        self.assertIn('COMMIT', self.details('SELECT "commit"', rule='mode-change'))
    def test_side_pg_functions(self) -> None:
        for word in ('pg_read_file', 'pg_read_binary_file', 'pg_ls_dir', 'lo_import', 'lo_export', 'dblink', 'dblink_exec', 'nextval', 'setval'):
            self.assertIn(word, self.details('SELECT ' + word + '()', rule='side-effect'))
    def test_side_pg_quoted_function_name(self) -> None:
        self.assertIn('pg_read_file', self.details('SELECT "pg_read_file"()', rule='side-effect'))
    def test_postgres_large_object_mutators_are_side_effects(self) -> None:
        names = ('lo_put', 'lo_unlink', 'lo_from_bytea', 'lo_creat', 'lo_create',
                 'lowrite', 'lo_truncate', 'lo_truncate64', 'lo_open')
        for name in names:
            with self.subTest(name=name):
                self.assertIn(name, self.details('SELECT pg_catalog.' + name + '(1)', rule='side-effect'))
                self.assertIn(name, self.details('SELECT "' + name + '"(1)', rule='side-effect'))
                self.assertEqual(self.details("SELECT '" + name + "()'", rule='side-effect'), '')
                self.assertEqual(self.details('SELECT 1 -- ' + name + '(1)', rule='side-effect'), '')
                self.assertEqual(self.details('SELECT ' + name + '(1)', 'mysql', 'side-effect'), '')
        self.assertEqual(self.details('SELECT lo_get(1)', rule='side-effect'), '')

    def test_postgres_control_functions_are_side_effects(self) -> None:
        names = ('set_config', 'pg_notify', 'pg_cancel_backend', 'pg_terminate_backend',
                 'pg_reload_conf', 'pg_rotate_logfile', 'pg_log_backend_memory_contexts',
                 'pg_advisory_lock', 'pg_advisory_lock_shared', 'pg_advisory_unlock',
                 'pg_advisory_unlock_all', 'pg_advisory_unlock_shared',
                 'pg_advisory_xact_lock', 'pg_advisory_xact_lock_shared',
                 'pg_try_advisory_lock', 'pg_try_advisory_lock_shared',
                 'pg_try_advisory_xact_lock', 'pg_try_advisory_xact_lock_shared')
        for name in names:
            with self.subTest(name=name):
                self.assertIn(name, self.details('SELECT pg_catalog.' + name + '(1)', rule='side-effect'))
                self.assertIn(name, self.details('SELECT "' + name + '"(1)', rule='side-effect'))
                self.assertEqual(self.details("SELECT '" + name + "(1)'", rule='side-effect'), '')
                self.assertEqual(self.details('SELECT 1 -- ' + name + '(1)', rule='side-effect'), '')
                self.assertEqual(self.details('SELECT ' + name + '(1)', 'mysql', 'side-effect'), '')
        self.assertEqual(self.details("SELECT current_setting('work_mem')", rule='side-effect'), '')

    def test_side_copy_plain_is_not_side_effect(self) -> None:
        self.assertEqual(self.details('COPY x TO stdout', rule='side-effect'), '')
    def test_side_mysql_get_lock_and_sleep(self) -> None:
        text = self.details('SELECT GET_LOCK(), SLEEP(1)', 'mysql', 'side-effect')
        self.assertIn('GET_LOCK', text)
        self.assertIn('SLEEP', text)
    def test_side_dialect_lists_are_separate(self) -> None:
        self.assertEqual(self.details('SELECT sleep()', rule='side-effect'), '')
        self.assertEqual(self.details('SELECT nextval()', 'mysql', 'side-effect'), '')
    def test_side_function_in_string_ignored(self) -> None:
        self.assertEqual(self.details("SELECT 'pg_read_file'", rule='side-effect'), '')
    def test_not_read_allowed_first_keywords(self) -> None:
        for word in ('select', 'with', 'show', 'explain', 'describe', 'desc', 'table', 'values'):
            self.assertEqual(self.details(word, rule='not-read'), '')
    def test_not_read_insert_update_delete_drop(self) -> None:
        for word in ('insert', 'update', 'delete', 'drop'):
            self.assertIn(word.upper(), self.details(word, rule='not-read'))
    def test_not_read_no_first_keyword(self) -> None:
        self.assertIn('has no first keyword', self.details('123', rule='not-read'))
    def test_not_read_leading_comment_hides_nothing(self) -> None:
        self.assertIn('DELETE', self.details('/* SELECT */ DELETE x', rule='not-read'))
    def test_not_read_parenthesised_select_ok(self) -> None:
        self.assertEqual(self.details('(SELECT 1)', rule='not-read'), '')
    def test_not_read_with_modifying_cte(self) -> None:
        for word in ('insert', 'update', 'delete', 'merge'):
            self.assertIn('WITH contains ' + word.upper(), self.details('WITH x AS (' + word + ') SELECT 1', rule='not-read'))
    def test_not_read_with_plain_cte_ok(self) -> None:
        self.assertEqual(self.details('WITH x AS (SELECT 1) SELECT 1', rule='not-read'), '')
    def test_with_quoted_write_words_are_identifiers(self) -> None:
        for dialect, identifier in (('postgres', '"delete"'), ('mysql', '`delete`'), ('mariadb', '`delete`')):
            sql = 'WITH x AS (SELECT ' + identifier + ' FROM t) SELECT * FROM x'
            with self.subTest(dialect=dialect):
                self.assertNotIn('WITH contains DELETE', self.details(sql, dialect, 'not-read'))
        self.assertIn('WITH contains DELETE', self.details('WITH x AS (DELETE FROM t RETURNING "delete") SELECT * FROM x', rule='not-read'))

    def test_explain_analyze_query_identifier_is_not_an_option(self) -> None:
        for dialect, sql in (('postgres', 'EXPLAIN SELECT "analyze" FROM metrics'),
                             ('postgres', 'EXPLAIN SELECT analyze FROM metrics'),
                             ('mysql', 'EXPLAIN SELECT `analyze` FROM metrics')):
            with self.subTest(dialect=dialect, sql=sql):
                self.assertEqual('', self.details(sql, dialect, 'not-read'))
        for sql in ('EXPLAIN ANALYZE SELECT 1', 'EXPLAIN (BUFFERS, ANALYZE TRUE) SELECT 1'):
            self.assertIn('EXPLAIN uses ANALYZE', self.details(sql, rule='not-read'))

    def test_not_read_explain_plain_ok(self) -> None:
        self.assertEqual(self.details('EXPLAIN SELECT 1', rule='not-read'), '')
    def test_not_read_select_into_postgres_only(self) -> None:
        self.assertIn('SELECT ... INTO', self.details('SELECT x INTO y', rule='not-read'))
        self.assertEqual(self.details('SELECT x INTO y', 'mysql', 'not-read'), '')

    def test_postgres_comment_ends_at_cr(self) -> None:
        sql = 'SELECT 1 -- note\r; DROP TABLE sample_items'
        self.assertIn('2 statements', self.details(sql, rule='stacked'))
        self.assertIn('DROP', self.details(sql, rule='not-read'))
        self.assertEqual(len(lex('SELECT 1 -- note\r\n; DROP TABLE t', 'postgres').statements), 2)

    def test_mariadb_specific_executable_comment_is_ambiguous(self) -> None:
        sql = 'SELECT 1 /*M! DROP TABLE sample_items */'
        self.assertIn('executable comment', self.details(sql, 'mariadb', 'ambiguous'))
        self.assertEqual(self.details(sql, 'mysql', 'ambiguous'), '')
        self.assertEqual(self.details(sql, 'postgres', 'ambiguous'), '')
        self.assertIn('executable comment', self.details('/*M! DROP TABLE sample_items */', 'mariadb', 'ambiguous'))

    def test_postgres_select_into_after_with_is_not_read_only(self) -> None:
        sql = 'WITH c AS (SELECT 1 AS x) SELECT x INTO sample_copy FROM c'
        self.assertIn('SELECT ... INTO', self.details(sql, rule='not-read'))
        self.assertEqual(self.details('WITH c AS (SELECT 1 AS x) SELECT x FROM c', rule='not-read'), '')
        self.assertEqual(self.details(sql, 'mysql', 'not-read'), '')
        quoted = 'WITH c AS (SELECT 1 AS "into") SELECT * FROM c'
        self.assertEqual(self.details(quoted, rule='not-read'), '')
        self.assertIn('SELECT ... INTO', self.details('WITH c AS (SELECT 1 AS "into") SELECT * INTO x FROM c', rule='not-read'))
        self.assertIn('SELECT ... INTO', self.details('"x"; WITH c AS (SELECT 1) SELECT * INTO x FROM c', rule='not-read'))
        self.assertIn('SELECT ... INTO', self.details('""; WITH c AS (SELECT 1) SELECT * INTO x FROM c', rule='not-read'))
    def test_not_read_keyword_escaped_and_cut(self) -> None:
        self.assertIn('A' * 40 + '...', self.details('a' * 41, rule='not-read'))
    def test_mode_set_session_characteristics(self) -> None:
        self.assertIn('SET SESSION CHARACTERISTICS', self.details('SET SESSION CHARACTERISTICS', rule='mode-change'))
    def test_mode_read_write(self) -> None:
        self.assertIn('READ WRITE', self.details('SET TRANSACTION READ WRITE', rule='mode-change'))
    def test_mode_transaction_read_only(self) -> None:
        self.assertIn('transaction_read_only', self.details('SET transaction_read_only', rule='mode-change'))
    def test_mode_tx_read_only(self) -> None:
        self.assertIn('tx_read_only', self.details('SET tx_read_only', rule='mode-change'))
    def test_mode_default_transaction_read_only(self) -> None:
        self.assertIn('default_transaction_read_only', self.details('SET default_transaction_read_only', rule='mode-change'))
    def test_mode_set_transaction(self) -> None:
        self.assertIn('SET TRANSACTION', self.details('SET TRANSACTION', rule='mode-change'))
    def test_mode_reset_all(self) -> None:
        self.assertIn('RESET ALL', self.details('RESET ALL', rule='mode-change'))
    def test_mode_discard(self) -> None:
        self.assertIn('DISCARD', self.details('DISCARD ALL', rule='mode-change'))
    def test_mode_end_matches_case_end(self) -> None:
        self.assertIn('END', self.details('SELECT CASE WHEN 1 THEN 1 END', rule='mode-change'))
    def test_side_do_block(self) -> None:
        self.assertIn('DO', self.details('DO $$x$$', rule='side-effect'))
    def test_side_copy_to_program(self) -> None:
        self.assertIn('COPY ... TO PROGRAM', self.details('COPY x TO PROGRAM', rule='side-effect'))
    def test_side_copy_from_program(self) -> None:
        self.assertIn('COPY ... FROM PROGRAM', self.details('COPY x FROM PROGRAM', rule='side-effect'))
    def test_side_mysql_load_file(self) -> None:
        self.assertIn('LOAD_FILE', self.details('SELECT LOAD_FILE()', 'mysql', 'side-effect'))
    def test_side_mysql_into_outfile(self) -> None:
        self.assertIn('INTO OUTFILE', self.details('SELECT 1 INTO OUTFILE', 'mysql', 'side-effect'))
    def test_side_mysql_into_dumpfile(self) -> None:
        self.assertIn('INTO DUMPFILE', self.details('SELECT 1 INTO DUMPFILE', 'mysql', 'side-effect'))
    def test_side_mysql_load_data(self) -> None:
        self.assertIn('LOAD DATA', self.details('LOAD DATA', 'mysql', 'side-effect'))
    def test_not_read_explain_analyze(self) -> None:
        self.assertIn('EXPLAIN uses ANALYZE', self.details('EXPLAIN ANALYZE SELECT 1', rule='not-read'))

    def test_not_read_postgres_explain_analyse(self) -> None:
        for sql in ('EXPLAIN ANALYSE DELETE FROM sample_items',
                    'EXPLAIN (ANALYSE, BUFFERS) UPDATE sample_items SET x = 1',
                    'EXPLAIN (BUFFERS, ANALYSE TRUE) DELETE FROM sample_items',
                    'EXPLAIN(ANALYSE) DELETE FROM sample_items'):
            with self.subTest(sql=sql):
                self.assertIn('EXPLAIN uses ANALYSE', self.details(sql, rule='not-read'))

    def test_not_read_explain_analyse_identifier(self) -> None:
        for sql in ('EXPLAIN SELECT * FROM analyse', 'EXPLAIN SELECT "analyse" FROM x'):
            with self.subTest(sql=sql):
                self.assertEqual('', self.details(sql, rule='not-read'))
