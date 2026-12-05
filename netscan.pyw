# Double-click this file (Windows) to open NetScan without a console window.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netscan.gui import main
main()
