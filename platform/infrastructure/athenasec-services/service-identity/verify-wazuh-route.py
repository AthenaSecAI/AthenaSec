"""Read the manager's installed hook destinations without printing credentials or sending alerts."""

from collections import Counter
from pathlib import Path
import re
from urllib.parse import urlsplit

try:
    config = Path("/var/ossec/etc/ossec.conf").read_text()
except OSError as error:
    raise SystemExit(f"Wazuh manager route could not be read ({type(error).__name__}).") from None

config = re.sub(r"<!--.*?-->", "", config, flags=re.S)
hooks = re.findall(r"<hook_url>\s*([^<]+?)\s*</hook_url>", config)
ports = Counter()
for hook in hooks:
    try:
        url = urlsplit(hook)
        if url.path == "/api/v1/integrations/wazuh/alerts":
            ports[url.port or (443 if url.scheme == "https" else 80)] += 1
    except ValueError:
        continue

for port, count in sorted(ports.items()):
    print(f"Wazuh Manager integration hooks for AthenaSec port {port}: {count}")
if not ports:
    print("No Wazuh Manager hook uses the standard AthenaSec ingestion path.")
print("The file forwarder's checkpoint and service state were preserved.")
