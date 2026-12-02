categories = {}
current = "Other"

with open("services.txt", encoding="utf-8") as file:
    for line in file:
        line = line.strip()
        if line == "":
            continue
        if line.startswith("#"):
            current = line[1:].strip()
            categories[current] = []
        else:
            if current not in categories:
                categories[current] = []
            categories[current].append(line.lower())

total = 0
for name in categories:
    words = categories[name]
    print(name, "(" + str(len(words)) + "):", ", ".join(words))
    total = total + len(words)

print()
print("Total keywords:", total)