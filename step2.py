import requests
import time

url = "https://crt.sh/?q=%25nafath%25&output=json"

for attempt in range(1, 4):
    print("Attempt", attempt)
    try:
        response = requests.get(url, timeout=60)
        if response.status_code == 200:
            data = response.json()
            print("Certificates found:", len(data))
            for cert in data[:10]:
                print(cert["name_value"])
            break
        else:
            print("Server error:", response.status_code)
    except Exception as error:
        print("Could not connect:", error)
    time.sleep(10)
else:
    print("Could not check. crt.sh is not working right now.")