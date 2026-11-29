import sys
from . import cli

sys.exit(cli.main(sys.argv[1:], sys.stdout, sys.stderr, sys.stdin.buffer))
