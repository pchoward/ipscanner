import sys


def run() -> int:
    if len(sys.argv) == 1:  # no arguments -> graphical interface
        try:
            from .gui import main as gui_main
        except ImportError as e:  # e.g. Python built without Tkinter
            print(f"GUI unavailable ({e}); use command-line options, see --help", file=sys.stderr)
            return 1
        gui_main()
        return 0
    from .cli import main
    return main()


if __name__ == "__main__":
    sys.exit(run())
