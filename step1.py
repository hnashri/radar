import requests

url = "https://crt.sh/?q=%25nafath%25&output=json"

response = requests.get(url, timeout=60)
data = response.json()

print("Certificates found:", len(data))

for cert in data[:10]:
    print(cert["name_value"])
    