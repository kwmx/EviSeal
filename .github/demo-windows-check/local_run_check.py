"""Start the local demo on Windows, check both programs answer, then stop it with Ctrl+Break.

For the faisal/demo-windows-check branch only; never merged.
"""

import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

BACKEND = "http://127.0.0.1:8000/health"
FRONTEND = "http://127.0.0.1:8501/_stcore/health"


def status(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=5) as reply:
            return str(reply.status)
    except Exception as error:  # noqa: BLE001
        return type(error).__name__


python = Path(".venv/Scripts/python.exe")
process = subprocess.Popen(
    [str(python), "scripts/demo_setup.py", "--local"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
    env={**os.environ, "PYTHONUNBUFFERED": "1"},
    creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
)
ready = False
for line in process.stdout:
    print(line, end="", flush=True)
    if "runs until you press Ctrl+C" in line:
        ready = True
        break
if not ready:
    print("The demo never said it was ready; exit", process.wait())
    sys.exit(1)

answers = {"backend": status(BACKEND), "web app": status(FRONTEND)}
print("While running:", answers, flush=True)
os.kill(process.pid, signal.CTRL_BREAK_EVENT)
rest, _ = process.communicate(timeout=90)
print(rest, end="")
print("Exit code after Ctrl+Break:", process.returncode)
time.sleep(3)
after = {"backend": status(BACKEND), "web app": status(FRONTEND)}
print("After stopping:", after)
ok = (
    answers == {"backend": "200", "web app": "200"}
    and "Stopping the demo." in rest
    and process.returncode == 0
    and "200" not in after.values()
)
print("RESULT:", "pass" if ok else "FAIL")
sys.exit(0 if ok else 1)
