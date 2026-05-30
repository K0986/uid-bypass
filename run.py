# run.py — quick launcher
"""Run the interceptor without remembering the mitmdump flags."""
import subprocess, sys, os
from pathlib import Path

os.chdir(Path(__file__).parent)
subprocess.run([
    sys.executable, "-m", "mitmproxy.tools.main",
    "mitmdump",
    "-s", "interceptor.py",
    "-p", "8080",
    "--set", "block_global=false",
    "--allow-hosts", "loginbp.ggpolarbear.com",
], check=True)
