ARABIZI = [("th", "z"), ("th", "d"), ("dh", "z"), ("q", "k"), ("q", "g"),
           ("ee", "i"), ("oo", "u"), ("aa", "a"), ("kh", "k")]


def make_variants(word):
    variants = {word: "exact"}

    for old, new in ARABIZI:
        if old in word:
            variant = word.replace(old, new)
            if variant not in variants:
                variants[variant] = "arabizi"

    if len(word) >= 5:
        for i in range(len(word)):
            variant = word[:i] + word[i] + word[i:]
            if variant not in variants:
                variants[variant] = "typo"
        for i in range(len(word) - 1):
            variant = word[:i] + word[i + 1] + word[i] + word[i + 2:]
            if variant not in variants:
                variants[variant] = "typo"

    return variants


keywords = []
with open("services.txt", encoding="utf-8") as file:
    for line in file:
        line = line.strip()
        if line != "" and not line.startswith("#"):
            keywords.append(line.lower())

total = 0
for word in keywords:
    variants = make_variants(word)
    total = total + len(variants)
    print(word, "->", len(variants), "variants")

print()
print("Example: nafath")
for variant, kind in make_variants("nafath").items():
    print("  ", variant, "(" + kind + ")")

print()
print("Total variants:", total)