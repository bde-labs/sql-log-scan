# SQL log scan

Use synthetic data only. This offline tool is an after-the-fact triage aid for logs, not a read-only gate. It never connects to a database or executes SQL. Keyword and lexer checks are exactly what the published advisories show can be bypassed: DBHub issue 504 in the [DBHub repository](https://github.com/bytebase/dbhub) and [pgEdge advisory](https://github.com/pgEdge/pgedge-postgres-mcp/security/advisories/GHSA-j7mp-839j-jrm7).

The real boundary is a database role without write grants, a read-only transaction set on `BEGIN`, and one statement per protocol message. A clean scan does not prove that no write happened. PostgreSQL is scanned with both standard and legacy backslash string behavior because session settings are not known. `end` also matches `CASE ... END`, a known false positive. The lexer does not model executable comments (`/*!` and MariaDB `/*M!` are reported as `ambiguous`), other `sql_mode` values, SQL Server, SQLite, Oracle, or SurrealQL.

PostgreSQL `U&"..."` identifiers are reported as `ambiguous` because Unicode escapes and custom escape characters are not decoded.

From this directory, run `python3 -B -m sql_log_scan samples/clean.jsonl`, or pass `-` to read standard input. Exit code 0 means no findings, 1 means findings, and 2 means an input or command-line error.
