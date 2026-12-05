# Entry point for the command-line executable (netscan-cli.exe).
import sys

from netscan.cli import main

if __name__ == "__main__":
    sys.exit(main())
