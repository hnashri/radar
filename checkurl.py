import sys
import time

from urlscan import scan_private, read_result, summarise_result

# checkurl.py: ask urlscan to open ONE link privately and tell us what it saw.
# Usage: python checkurl.py https://example.com/path
url = sys.argv[1]
uuid = scan_private(url)
if uuid is None:
    exit()
print("Private scan sent, waiting ...")
for attempt in range(9):
    time.sleep(10)
    result = read_result(uuid)
    if result is not None:
        print(summarise_result(result))
        print("Report: https://urlscan.io/result/" + uuid + "/")
        break
else:
    print("Not ready yet. Report: https://urlscan.io/result/" + uuid + "/")
