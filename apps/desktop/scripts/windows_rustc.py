"""Enable the required nightly library gate only for its std-using crate."""
import subprocess
import sys

compiler, *arguments = sys.argv[1:]
crate = None
if '--crate-name' in arguments:
    crate = arguments[arguments.index('--crate-name') + 1]
if crate == 'martyrdom_chat_forensics':
    arguments.append('-Zcrate-attr=feature(windows_by_handle)')
raise SystemExit(subprocess.call([compiler, *arguments]))
