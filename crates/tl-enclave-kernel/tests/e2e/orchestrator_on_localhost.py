"""Runs the real orchestrator against one local server that plays the metadata server, the bucket and the broker.

    python3 -I orchestrator_on_localhost.py <orchestrator.py> <http://127.0.0.1:port> <closed-pins.json> <descriptor of the channel>
"""
import importlib.util
import sys
from pathlib import Path

code, base, pins, channel = sys.argv[1:]
spec = importlib.util.spec_from_file_location("orchestrator", code)
orchestrator = sys.modules["orchestrator"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(orchestrator)
orchestrator.METADATA, orchestrator.STORAGE = f"{base}/computeMetadata/v1/instance", base
orchestrator.PINS_FILE = Path(pins)
sys.exit(orchestrator.main(int(channel)))
