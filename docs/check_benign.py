"""Evaluate frozen rules against three fresh benign HTTP captures offline."""
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "scripts"))
from generate_pcap import Capture, START, request, web

cases = {
    "catalog": [("/catalog?page=" + str(i), 200, "OK") for i in range(1, 9)],
    "assets": [("/assets/icon-" + str(i) + ".svg", 304, "Not Modified") for i in range(16)],
    "redirect": [("/help", 301, "Moved Permanently"), ("/support", 200, "OK"),
                 ("/favicon.ico", 404, "Not Found")],
}

with tempfile.TemporaryDirectory() as tmp:
    for i, (name, pages) in enumerate(cases.items()):
        cap = Capture(name, START + 86400 * 7 + 600 * i)
        for path, code, label in pages:
            web(cap, "192.168.56.72", request("GET", path), code, label)
            cap.wait(1)
        cap.write(tmp)
        for mode in ("baseline", "tuned"):
            out = Path(tmp) / "result.json"
            subprocess.run(["bash", str(root / "scripts/run_snort.sh"),
                            str(Path(tmp) / (name + ".pcap")), str(out), mode], check=True)
            print(name, mode, len(pages), len(cap.packets), len(out.read_text().splitlines()))
