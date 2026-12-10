"""Check, on real Windows, that a stray quote in PATH hides a credential helper from Docker.

Then check the demo script's two fixes. For the faisal/demo-windows-check branch only.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "scripts")
import demo_setup as d  # noqa: E402

work = Path(tempfile.mkdtemp())
tools = work / "helper tools"
tools.mkdir()
# Any program will do as the helper: Docker either finds it or says it can't.
shutil.copy(shutil.which("findstr.exe"), tools / "docker-credential-evtest.exe")
settings = work / "dot-docker"
settings.mkdir()
(settings / "config.json").write_text(json.dumps({"credsStore": "evtest"}))
os.environ["DOCKER_CONFIG"] = str(settings)
os.environ["PATH"] = os.environ["PATH"] + ';"C:\\Program Files\\Stray Tool;' + str(tools)

pull = ["docker", "pull", "hello-world:eviseal-no-such-tag"]


def docker_says(label: str) -> str:
    text = d.output_text(d.capture_command(pull))
    print(f"{label}: {text}")
    return text


where = subprocess.run(["where.exe", "docker-credential-evtest"], capture_output=True, text=True)
print("where.exe finds the helper:", where.returncode == 0, where.stdout.strip())
print("Python finds the helper:", shutil.which("docker-credential-evtest"))
print("Unmatched quote entry:", d.unmatched_quote_entry(os.environ["PATH"]))
before = docker_says("Docker before any fix")
fixer = d.DockerFixer(platform="win32", config_file=settings / "config.json")
print("helpers_hidden:", fixer.helpers_hidden())
problem = d.diagnose(before, "win32", settings / "config.json")
print("Diagnosis:", problem.key if problem else None)
print("Fix 1 applied:", fixer.apply("credentials"))
after_first = docker_says("Docker after putting the helper's folder first")
print("Fix 2 applied:", fixer.apply("credentials"))
after_second = docker_says("Docker with settings that name no helper")
print("Tried:", json.dumps(fixer.tried, indent=2))
results = {
    "the stray quote hides the helper from Docker": "executable file not found" in before,
    "Python and where.exe still find it": where.returncode == 0
    and shutil.which("docker-credential-evtest") is not None,
    "fix 1 lets Docker find the helper": "executable file not found" not in after_first,
    "fix 2 gets past the helper to the registry": "error getting credentials" not in after_second,
}
print(json.dumps(results, indent=2))
print("RESULT:", "pass" if all(results.values()) else "FAIL")
sys.exit(0 if all(results.values()) else 1)
