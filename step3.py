import requests
import time

services = ["nafath", "tawakkalna", "stcpay", "sdaia"]


def get_certificates(word):
    url = "https://crt.sh/?q=%25" + word + "%25&output=json"
    for attempt in range(1, 4):
        try:
            response = requests.get(url, timeout=60)
            if response.status_code == 200:
                return response.json()
            print("  Server error:", response.status_code)
        except Exception as error:
            print("  Could not connect:", error)
        time.sleep(10)
    return None


print("Control check: absher")
control = get_certificates("absher")
if not control:
    print("crt.sh is not working right now. Try again later.")
    exit()
print("crt.sh is working. absher has", len(control), "certificates")
print()

results = {}
for word in services:
    print("Checking", word, "...")
    data = get_certificates(word)
    if data is None:
        results[word] = "could not check"
    else:
        results[word] = len(data)
    time.sleep(5)

print()
print("Summary:")
for word in results:
    print(word, ":", results[word])