import sys
from typing import BinaryIO, List, Optional, TextIO
from .entries import parse_entries
from .load import InputError, decode_text, read_text
from .report import render
from .rules import analyze_entry


def main(argv: List[str], stdout: TextIO, stderr: TextIO, stdin: Optional[BinaryIO] = None) -> int:
    try:
        if len(argv) != 1:
            raise InputError('expected one FILE argument')
        path = argv[0]
        if path.startswith('-') and path != '-':
            raise InputError('unknown option')
        if path == '-':
            if stdin is None:
                raise InputError('cannot read input')
            try:
                text = decode_text(stdin.read(8388609))
            except OSError:
                raise InputError('cannot read input')
        else:
            text = read_text(path)
        entries = parse_entries(text)
        findings = [finding for entry in entries for finding in analyze_entry(entry)]
        output, code = render(entries, findings)
        stdout.write(output)
        return code
    except InputError as error:
        stderr.write('error: %s\n' % error)
        return 2


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdout, sys.stderr, sys.stdin.buffer)
