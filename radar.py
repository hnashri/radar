import re
import requests
import sqlite3
import time
import unicodedata
from datetime import datetime
import base64
from difflib import SequenceMatcher
from cryptography import x509

LOGS = [
    "https://ct.cloudflare.com/logs/nimbus2027/ct/v1/",
    "https://ct.googleapis.com/logs/eu1/xenon2027h1/ct/v1/",
    "https://ct.googleapis.com/logs/us1/argon2027h1/ct/v1/",
]
MAX_AGE_MINUTES = 60
MAX_PER_RUN = 2000
BAIT_WORDS = ["login", "verify", "update", "secure", "account", "pay", "gov", "ksa", "sa",
              "track", "express", "post", "delivery", "pack"]
ARABIZI = [("th", "z"), ("th", "d"), ("dh", "z"), ("q", "k"), ("q", "g"),
           ("ee", "i"), ("oo", "u"), ("aa", "a"), ("kh", "k")]
BASE_SCORE = {"exact": 40, "arabizi": 50, "typo": 50, "similar": 50, "context": 40, "missing": 50,
              "lookalike": 60}

KIND_AR = {"exact": "استخدام الاسم نفسه", "arabizi": "كتابة بالعربيزي",
           "typo": "خطأ إملائي متعمد", "similar": "اسم مشابه",
           "context": "اسم قصير مع كلمة سياق", "missing": "حرف ناقص",
           "lookalike": "أرقام أو حروف تشبه حروف الاسم (0 بدل o، 1 بدل l، rn بدل m)"}
LEVEL_AR = {"HIGH": "عالية", "MEDIUM": "متوسطة", "LOW": "منخفضة"}
LOOKALIKES = {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
              "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
              "α": "a", "ο": "o", "ν": "v", "ι": "i"}
NAMES_AR = {
    "absher": "أبشر", "abshir": "أبشر", "nafath": "نفاذ", "tawakkalna": "توكلنا",
    "sehhaty": "صحتي", "muqeem": "مقيم", "qiwa": "قوى",
    "zatca": "هيئة الزكاة والضريبة والجمارك", "najiz": "ناجز", "etimad": "اعتماد",
    "nusuk": "نسك", "musaned": "مساند", "ajeer": "أجير", "ajer": "أجير", "iger": "أجير",
    "ejar": "إيجار", "gosi": "التأمينات الاجتماعية", "muroor": "المرور",
    "saher": "ساهر", "balady": "بلدي", "moi": "وزارة الداخلية", "ehsan": "منصة إحسان",
    "alrajhi": "مصرف الراجحي", "alahli": "البنك الأهلي", "snb": "البنك الأهلي",
    "riyadbank": "بنك الرياض", "alinma": "مصرف الإنماء", "albilad": "بنك البلاد",
    "aljazira": "بنك الجزيرة", "bankaljazira": "بنك الجزيرة", "aljazeera": "بنك الجزيرة",
    "sabb": "البنك السعودي الأول", "saudiawwal": "البنك السعودي الأول",
    "sama": "البنك المركزي السعودي", "smasco": "سماسكو",
    "stcpay": "STC Pay", "stcbank": "بنك STC", "mada": "مدى", "tamara": "تمارا",
    "tabby": "تابي", "sadad": "سداد", "sdad": "سداد", "mobily": "موبايلي",
    "splonline": "البريد السعودي (سبل)", "spl": "البريد السعودي (سبل)",
    "aramex": "أرامكس", "aramx": "أرامكس", "aremex": "أرامكس",
    "smsa": "سمسا", "smsaexpress": "سمسا", "zajil": "زاجل", "zajjl": "زاجل", "zajel": "زاجل",
    "alsaifexpress": "السيف إكسبرس", "hungerstation": "هنقرستيشن", "jahez": "جاهز",
    "saudia": "الخطوط السعودية", "flynas": "طيران ناس", "flyadeal": "طيران أديل",
    "riyadhseason": "موسم الرياض",
    "alfransi": "البنك السعودي الفرنسي", "saib": "البنك السعودي للاستثمار",
    "arabnational": "البنك العربي الوطني", "urpay": "يور باي", "tiqmo": "تيقمو",
    "zain": "زين", "salam": "سلام موبايل", "lebara": "ليبارا", "virginmobile": "فيرجن موبايل",
    "mrsool": "مرسول", "thechefz": "ذا شفز", "keeta": "كيتا", "careem": "كريم",
    "aymakan": "أي مكان", "noon": "نون", "toyou": "تويو", "ninja": "نينجا",
    "riyadhair": "طيران الرياض", "sakani": "سكني", "mudad": "مدد", "mawid": "موعد",
    "tadawul": "تداول",
    "derayah": "Derayah",
    "jadwa": "Jadwa",
    "nayifat": "Nayifat",
    "geidea": "جيديا",
    "hyperpay": "HyperPay",
    "paytabs": "PayTabs",
    "moyasar": "ميسر",
    "darahem": "دراهم",
    "simah": "سمة",
    "enjaz": "إنجاز",
    "saudipayments": "المدفوعات السعودية",
    "redbullmobile": "Red Bull Mobile",
    "marafiq": "Marafiq",
    "saudielectricity": "Saudi Electricity",
    "almosafer": "Almosafer",
    "rehlat": "Rehlat",
    "shgardi": "شقردي",
    "albaik": "البيك",
    "herfy": "هرفي",
    "shawarmer": "شاورمر",
    "lugmety": "لقيمات",
    "foodics": "Foodics",
    "jarir": "جرير",
    "nahdi": "Nahdi",
    "aldawaa": "Al-Dawaa",
    "goldenscent": "Golden Scent",
    "ounass": "Ounass",
    "namshi": "Namshi",
    "floward": "فلاورد",
    "mumzworld": "Mumzworld",
    "cenomi": "فوكس وغيرها",
    "othaim": "Al Othaim",
    "bindawood": "BinDawood",
    "alshaya": "Alshaya",
    "imile": "iMile",
    "tawuniya": "التعاونية",
    "medgulf": "Medgulf",
    "malath": "Malath",
    "wasfaty": "وصفتي",
    "vezeeta": "Vezeeta",
    "madrasati": "مدرستي",
    "qiyas": "قياس",
    "jadarat": "جدارات",
    "mawhiba": "موهبة",
    "taqat": "طاقات",
    "doroob": "دروب",
    "wasalt": "Wasalt",
    "bayut": "Bayut",
    "mullak": "مُلاك",
    "mojaz": "موجز",
    "syarah": "سيارة",
    "haraj": "حراج",
    "petromin": "Petromin",
    "webook": "Webook",
    "ticketmx": "TicketMX",
    "platinumlist": "Platinumlist",
    "mdlbeast": "MDLBEAST",
    "stctv": "STC TV",
    "jawwy": "Jawwy",
    "joodeskan": "جود الإسكان",
    "ksrelief": "KSrelief",
    "monshaat": "منشآت",
    "fasah": "فسح",
    "logisti": "لوجستي",
    "ksavisa": "تأشيرة السعودية",
    "investsaudi": "استثمر في السعودية",
    "visitsaudi": "روح السعودية",
    "citizenaccount": "حساب المواطن",
    "istitlaa": "استطلاع",
    "kollonaamn": "كلنا أمن",
    "mawani": "Mawani",
    "senaei": "صناعي",
    "mutaasil": "متصل",
    "jeddahseason": "Jeddah Season",
    "riyadhmetro": "النقل العام",
    "saptco": "SAPTCO",
    "visionbank": "بنك الرؤية",
    "snbcapital": "SNB Capital",
    "riyadcapital": "Riyad Capital",
    "emkan": "إمكان",
    "paylink": "Paylink",
    "rasid": "Rasid",
    "flyin": "Flyin",
    "extra": "إكسترا",
    "danube": "Danube",
    "panda": "Panda",
    "niceone": "Nice One",
    "tamimi": "Tamimi",
    "centrepoint": "Centrepoint",
    "barq": "برق",
    "walaa": "Walaa",
    "bupa": "Bupa",
    "enaya": "Enaya",
    "seha": "صحة",
    "noor": "نور",
    "hadaf": "هدف",
    "wafi": "وافي",
    "aqar": "عقار",
    "najm": "نجم",
    "morni": "مرني",
    "theeb": "Theeb",
    "yelo": "Yelo",
    "lumi": "Lumi",
    "shahid": "Shahid",
    "hafiz": "حافز",
    "saber": "سابر",
    "masar": "مسار",
    "naama": "نما",
    "futurex": "FutureX",
    "tamm": "تم",
    "furas": "فرص",
    "hafil": "حافل",
}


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
    # One letter missing: "abshr", "nafth". Only for names of 6+ letters. Many of these are
    # real words or names ("asher" from absher, "alina" from alinma), so a missing-letter
    # match only counts next to a context word like sa, ksa, login or bank.
    if len(word) >= 6:
        for i in range(len(word)):
            variant = word[:i] + word[i + 1:]
            if variant not in variants:
                variants[variant] = "missing"
    return variants


def entry_age_minutes(entry):
    leaf = base64.b64decode(entry["leaf_input"])
    issued_ms = int.from_bytes(leaf[2:10], "big")
    return (time.time() * 1000 - issued_ms) / 60000


def pick_fresh_log():
    for log in LOGS:
        try:
            sth = requests.get(log + "get-sth", timeout=30).json()
            last = sth["tree_size"] - 1
            url = log + "get-entries?start=" + str(last) + "&end=" + str(last)
            newest = requests.get(url, timeout=30).json()["entries"][0]
            age = entry_age_minutes(newest)
            print("  ", log, "-> newest certificate is", round(age), "minutes old")
            if age <= MAX_AGE_MINUTES:
                return log, sth
            print("     WARNING: this log looks frozen, trying the next one")
        except Exception as error:
            print("  ", log, "-> could not read:", error)
    return None, None


def get_domains(entry):
    leaf = base64.b64decode(entry["leaf_input"])
    entry_type = int.from_bytes(leaf[10:12], "big")
    if entry_type == 0:
        length = int.from_bytes(leaf[12:15], "big")
        der = leaf[15:15 + length]
    else:
        extra = base64.b64decode(entry["extra_data"])
        length = int.from_bytes(extra[0:3], "big")
        der = extra[3:3 + length]
    try:
        cert = x509.load_der_x509_certificate(der)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return san.value.get_values_for_type(x509.DNSName)
    except Exception:
        return []


def clean(domain):
    domain = domain.lower()
    if domain.startswith("*."):
        domain = domain[2:]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def decode_domain(domain):
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except Exception:
                pass
        labels.append(label)
    return ".".join(labels)


def to_latin(text):
    result = ""
    for letter in text:
        if letter in LOOKALIKES:
            letter = LOOKALIKES[letter]
        letter = unicodedata.normalize("NFKD", letter)[0]
        result = result + letter
    return result


def get_parts(domain):
    name = domain.rsplit(".", 1)[0]
    parts = []
    for part in name.replace(".", "-").split("-"):
        letters = ""
        for letter in part:
            if not letter.isdigit():
                letters = letters + letter
        if letters != "":
            parts.append(letters)
    return parts


def similarity(a, b):
    return SequenceMatcher(None, a, b).ratio()


# Words that LOOK like our keywords but are something else:
# real words in other languages and common personal names.
# We remove them from a domain before matching.
def read_common_words(file_name):
    words = []
    try:
        with open(file_name, encoding="utf-8") as file:
            for line in file:
                line = line.strip().lower()
                if line != "" and not line.startswith("#"):
                    words.append(line)
    except FileNotFoundError:
        pass
    return sorted(words, key=len, reverse=True)


COMMON_WORDS = read_common_words("common_words.txt")

# Words that phishers glue next to a brand name: "aramex" + "store", "aramex" + "support".
RELATED_WORDS = ["login", "verify", "update", "secure", "account", "pay", "track", "express",
                 "post", "deliv", "pack", "parcel", "ship", "store", "support", "service",
                 "client", "info", "online", "ksa", "saudi", "bank", "sms", "notif", "portal",
                 "help", "care", "invest", "gov", "press"]
COUNTRY_WORDS = ["sa", "ksa", "ar"]


# Damerau distance: how many single-letter edits (add, remove, change, swap two
# neighbours) turn one word into the other. "smseexpress" -> "smsaexpress" = 1.
def edit_distance(a, b):
    rows = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        rows[i][0] = i
    for j in range(len(b) + 1):
        rows[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            rows[i][j] = min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                rows[i][j] = min(rows[i][j], rows[i - 2][j - 2] + 1)
    return rows[len(a)][len(b)]


def get_tokens(domain):
    labels = domain.split(".")[:-1]
    while len(labels) > 1 and labels[-1] in ["com", "net", "org", "gov", "edu", "co", "ac", "sch"]:
        labels = labels[:-1]
    tokens = []
    for label in labels:
        token = ""
        for letter in label + "-":
            if letter.isalpha():
                token = token + letter
            else:
                if token != "":
                    tokens.append(token)
                token = ""
    return tokens


def remove_common_words(token):
    for word in COMMON_WORDS:
        token = token.replace(word, " ")
    return [piece for piece in token.split(" ") if piece != ""]


def has_related_word(text):
    for word in RELATED_WORDS:
        if word in text:
            return True
    return False


def match_token(token, word, variant, kind, has_context, whole_label):
    # 1) The whole token is the name (or its variant): "aramex", "absheer", "alrahji"
    if token == variant:
        if kind == "missing":
            return has_context
        if len(variant) < 5 and kind != "exact":
            return has_context
        return True
    # 2) Long names (6+ letters) at the start or end, with a short or related rest:
    #    "alrajhico", "araamexar", "aramexstore"
    if len(word) >= 6 and (token.startswith(variant) or token.endswith(variant)):
        rest = token.replace(variant, "", 1)
        return len(rest) <= 4 or has_related_word(rest)
    # 2b) 5-letter names at the start or end: only one extra letter, a country word
    #     or a related word: "zajills", "nusuksa". Not "jaeertcq".
    #     The one-extra-letter case needs a clean label (no digits or junk around it).
    if len(word) == 5 and (token.startswith(variant) or token.endswith(variant)):
        rest = token.replace(variant, "", 1)
        if (len(rest) <= 1 and whole_label) or rest in COUNTRY_WORDS or has_related_word(rest):
            return True
    # 3) Anywhere inside a longer token only counts next to a related word:
    #    "packaginaramexs" yes, "asdasdadad" no
    if len(word) >= 5 and variant in token:
        rest = token.replace(variant, " ", 1)
        return has_related_word(rest)
    # 4) Long names (8+ letters) with one wrong letter: "smseexpress"
    if kind == "exact" and len(word) >= 8 and edit_distance(token, word) == 1:
        return True
    return False


# Digits and letter pairs that look like other letters: a1inma, aram3x, rnobily.
# "1" can stand for "l" or "i", so we try both sets.
LOOKALIKE_SWAPS = [
    [("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("rn", "m"), ("vv", "w")],
    [("0", "o"), ("1", "i"), ("3", "e"), ("4", "a"), ("5", "s"), ("rn", "m"), ("vv", "w")],
]


def find_matches(domain, all_variants, context_only, context_words):
    found = find_plain_matches(domain, all_variants, context_only, context_words)
    if found:
        return found
    for swaps in LOOKALIKE_SWAPS:
        swapped = domain
        for old, new in swaps:
            swapped = swapped.replace(old, new)
        if swapped == domain:
            continue
        # A name that only appears after the swap was hidden on purpose.
        hidden = find_plain_matches(swapped, all_variants, context_only, context_words)
        if hidden:
            return [(word, "lookalike", variant) for word, kind, variant in hidden]
    return found


def find_plain_matches(domain, all_variants, context_only, context_words):
    found = []
    matched_words = []

    # Another country's government domain (moi.gov.ly) is not a Saudi entity
    labels = domain.split(".")
    if len(labels) >= 3 and labels[-2] == "gov" and labels[-1] != "sa":
        return found

    whole_labels = domain.split(".")
    tokens = []
    for token in get_tokens(domain):
        tokens = tokens + remove_common_words(token)

    has_context = False
    for token in tokens:
        if token in context_words:
            has_context = True
    # A missing-letter match also accepts sa, ksa or a related word (login, verify...) next to it.
    has_hint = has_context or any(token in COUNTRY_WORDS or token in RELATED_WORDS for token in tokens)
    if has_context:
        for token in tokens:
            if token in context_only and token not in matched_words:
                found.append((token, "context", token))
                matched_words.append(token)

    for token in tokens:
        for word in all_variants:
            if word in matched_words:
                continue
            for variant, kind in all_variants[word].items():
                context = has_hint if kind == "missing" else has_context
                if match_token(token, word, variant, kind, context, token in whole_labels):
                    found.append((word, kind, variant))
                    matched_words.append(word)
                    break
    return found


def arabic_name(word):
    if word in NAMES_AR:
        return NAMES_AR[word]
    return word


# Letters that look like "/" in a domain name (absher.sa／login...). They make a fake
# address look like a real path. They raise the score only, never decide alone.
SLASH_LIKE = ["ノ", "ん", "⁄", "∕", "／", "⧸"]


# Free hosts: anyone can make a site here in a minute, with no ID. Many phishing pages
# in our data sit on these. Raises the score only.
FREE_HOSTS = ["pages.dev", "netlify.app", "vercel.app", "web.app", "firebaseapp.com",
              "workers.dev", "edgeone.dev", "weeblysite.com", "softr.app", "site.pro",
              "000webhostapp.com", "duckdns.org", "blogspot.com", "github.io", "pantheonsite.io", "start.page",
              "webcindario.com", "mybluehost.me", "webselfsite.net"]


def read_campaign_patterns(file_name):
    # Name patterns of campaigns we already saw (private file, may be missing).
    import re
    try:
        with open(file_name, encoding="utf-8") as file:
            return [re.compile(line.strip()) for line in file if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        return []


CAMPAIGN_PATTERNS = read_campaign_patterns("campaign_patterns.txt")


# Global brands work in many countries. Most fakes of them target other countries
# (aramex-track-au, aramex Tunisia ...), so they get a urlscan scan only when the name
# points to Saudi Arabia, or when there is scan room left over.
GLOBAL_BRANDS = ["aramex", "aramx", "aremex", "careem", "keeta", "imile", "lebara"]
SAUDI_HINTS = ["sa", "ksa", "saudi", "riyadh", "jeddah", "dammam", "makkah", "madinah", "mada", "sar"]
FOREIGN_HINTS = {"au": "AU", "australia": "AU", "nz": "NZ", "uae": "AE", "ae": "AE", "dubai": "AE",
                 "eg": "EG", "egypt": "EG", "jo": "JO", "jordan": "JO", "kw": "KW", "kuwait": "KW",
                 "qa": "QA", "qatar": "QA", "bh": "BH", "bahrain": "BH", "om": "OM", "oman": "OM",
                 "lb": "LB", "tn": "TN", "tunisie": "TN", "ma": "MA", "maroc": "MA", "pk": "PK",
                 "uk": "GB", "nl": "NL", "de": "DE", "fr": "FR", "it": "IT", "es": "ES", "tr": "TR"}


def name_parts(domain):
    return [part for part in re.split(r"[^a-z0-9]+", domain.lower()) if part]


def is_global_brand(domain):
    return any(brand in domain.lower() for brand in GLOBAL_BRANDS)


def saudi_hint(domain):
    return domain.lower().endswith(".sa") or any(part in SAUDI_HINTS for part in name_parts(domain))


def foreign_country(domain):
    # A global-brand name that names another country, like aramex.wq-track-au.com or aramex.venteek.tn.
    if not is_global_brand(domain) or saudi_hint(domain):
        return None
    for part in name_parts(domain):
        if part in FOREIGN_HINTS:
            return FOREIGN_HINTS[part]
    return None


OFFICIAL_DOMAINS = None


def official_inside(domain):
    # A real official domain used as the START of a fake one: absher.sa.fake-domain.com.
    # The real owner is the end of the name (fake-domain.com), not the beginning.
    global OFFICIAL_DOMAINS
    if OFFICIAL_DOMAINS is None:
        try:
            OFFICIAL_DOMAINS = read_allowlist("allowlist.txt")
        except FileNotFoundError:
            OFFICIAL_DOMAINS = []
    for good in OFFICIAL_DOMAINS:
        if ("." + domain).find("." + good + ".") >= 0 and not domain.endswith("." + good) and domain != good:
            return good
    return None


# Fuzzy matches (arabizi, typo, missing letter, lookalike...) are only a reason to LOOK at a
# domain, not proof. Alone they can reach MEDIUM at most. HIGH needs a sign of deliberate
# deception (letters from another script, slash-like letter, official domain at the start,
# a known campaign pattern) here, or independent evidence later (content, Safe Browsing, feeds).
FUZZY_KINDS = ["arabizi", "typo", "similar", "missing", "lookalike"]
# Free host, bait words and "not .sa" all come from the SAME place (the name), so together
# they add at most this much. Many weak name signals are still one piece of evidence.
NAME_SIGNALS_CAP = 15
# Fuzzy matches of short names (5 letters or less) are less sure: we lower the score a little.
SHORT_NAME = 5


def score_domain(domain, found):
    shown = decode_domain(domain)
    latin = to_latin(shown)
    word, kind, variant = found[0]
    score = BASE_SCORE[kind]
    deliberate = False
    if kind == "exact" or kind == "context":
        reasons = ["فيه اسم " + arabic_name(word) + " (" + word + ")"]
    else:
        percent = round(similarity(word, variant) * 100)
        reasons = [KIND_AR[kind] + ": " + variant + " بدل " + word
                   + " (تشابه " + str(percent) + "%)"]

    names = []
    for match in found:
        if arabic_name(match[0]) not in names:
            names.append(arabic_name(match[0]))
    if len(names) > 1:
        score = score + 20
        reasons.append("يجمع أكثر من جهة: " + " + ".join(names))

    if latin != domain:
        score = score + 20
        deliberate = True
        reasons.append("فيه حروف من لغة ثانية تشبه الإنجليزية، ويظهر كذا: " + shown)

    if any(letter in shown for letter in SLASH_LIKE):
        score = score + 15
        deliberate = True
        reasons.append("فيه حرف يشبه الشرطة المائلة (/) عشان يبين كأنه رابط رسمي")

    hidden = official_inside(latin)
    if hidden:
        score = score + 30
        deliberate = True
        reasons.append("نطاق رسمي (" + hidden + ") مدسوس في بداية نطاق غريب")

    for pattern in CAMPAIGN_PATTERNS:
        if pattern.match(latin):
            score = score + 20
            deliberate = True
            reasons.append("نفس نمط حملة تصيد سابقة")
            break

    name_signals = 0
    for host in FREE_HOSTS:
        if latin.endswith("." + host):
            name_signals = name_signals + 10
            reasons.append("على استضافة مجانية: " + host)
            break
    for bait in BAIT_WORDS:
        if bait in get_parts(latin):
            name_signals = name_signals + 10
            reasons.append("فيه كلمة طُعم: " + bait)
    if not latin.endswith(".sa"):
        name_signals = name_signals + 10
        reasons.append("مو نطاق سعودي (.sa)")
    if name_signals > NAME_SIGNALS_CAP:
        reasons.append("إشارات الاسم الضعيفة محسوبة بحد أقصى " + str(NAME_SIGNALS_CAP) + " لأنها كلها من الاسم نفسه")
        name_signals = NAME_SIGNALS_CAP
    score = score + name_signals

    if kind in FUZZY_KINDS and len(word) <= SHORT_NAME:
        score = score - 10
        reasons.append("اسم الجهة قصير (" + word + ")، فالتشابه أضعف كدليل")

    if score >= 70:
        level = "HIGH"
    elif score >= 50:
        level = "MEDIUM"
    else:
        level = "LOW"
    if level == "HIGH" and kind in FUZZY_KINDS and not deliberate:
        level = "MEDIUM"
        reasons.append("مطابقة تقريبية بدون دليل مستقل: أعلى شي متوسطة لين يجي دليل من المحتوى أو مصدر أمني")
    return score, level, reasons


def log_evidence(cursor, domain, signal, strength, direction, source):
    # Evidence log: what raised (+) or lowered (-) a domain, how strong, from where, and when.
    # "Strongly suspected" describes the weight of evidence, not a verdict that it is fraud.
    cursor.execute("""CREATE TABLE IF NOT EXISTS evidence_log (
        domain TEXT NOT NULL, at TEXT NOT NULL, signal TEXT NOT NULL,
        strength TEXT, direction TEXT, source TEXT)""")
    cursor.execute("INSERT INTO evidence_log (domain, at, signal, strength, direction, source) VALUES (?, ?, ?, ?, ?, ?)",
                   (domain, datetime.now().strftime("%Y-%m-%d %H:%M"), signal[:200], strength, direction, source))


def write_report(suspects, checked):
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = []
    lines.append("# تقرير رادار")
    lines.append("")
    lines.append("- **وقت الفحص:** " + now)
    lines.append("- **عدد الشهادات المفحوصة:** " + str(checked))
    lines.append("- **عدد النطاقات المشبوهة:** " + str(len(suspects)))

    number = 0
    for domain in suspects:
        found = suspects[domain]
        score, level, reasons = score_domain(domain, found)
        names = []
        kinds = []
        for match in found:
            if arabic_name(match[0]) not in names:
                names.append(arabic_name(match[0]))
            if KIND_AR[match[1]] not in kinds:
                kinds.append(KIND_AR[match[1]])
        number = number + 1
        lines.append("")
        lines.append("## " + str(number) + ". `" + domain + "`")
        lines.append("")
        if decode_domain(domain) != domain:
            lines.append("- **يظهر للمستخدم كذا:** `" + decode_domain(domain) + "`")
        lines.append("- **الجهة المحتمل انتحالها:** " + " + ".join(names))
        lines.append("- **نوع الانتحال:** " + " + ".join(kinds))
        lines.append("- **سبب الاشتباه:**")
        for reason in reasons:
            lines.append("  - " + reason)
        lines.append("- **الخطورة:** " + LEVEL_AR[level] + " (" + str(score) + ")")
        lines.append("- **الحالة:** يحتاج تحقق")

    with open("report.md", "w", encoding="utf-8") as file:
        file.write("\n".join(lines) + "\n")


def open_database():
    connection = sqlite3.connect("radar.db")
    cursor = connection.cursor()
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS domains (
        domain     TEXT PRIMARY KEY,
        first_seen TEXT NOT NULL,
        score      INTEGER NOT NULL,
        level      TEXT NOT NULL,
        entities   TEXT,
        status     TEXT NOT NULL DEFAULT 'needs_review'
    )
    """)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS runs (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        run_at      TEXT NOT NULL,
        log         TEXT NOT NULL,
        first_index INTEGER NOT NULL,
        last_index  INTEGER NOT NULL,
        checked     INTEGER NOT NULL,
        suspects    INTEGER NOT NULL
    )
    """)
    try:
        cursor.execute("ALTER TABLE runs ADD COLUMN skipped INTEGER NOT NULL DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    connection.commit()
    return connection


def read_allowlist(file_name):
    official = []
    with open(file_name, encoding="utf-8") as file:
        for line in file:
            line = line.strip().lower()
            if line != "" and not line.startswith("#"):
                official.append(line)
    return official


def is_official(domain, official):
    for good in official:
        if domain == good or domain.endswith("." + good):
            return True
    return False


def read_groups(file_name):
    groups = {}
    current = "Other"
    with open(file_name, encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if line == "":
                continue
            if line.startswith("#"):
                current = line[1:].strip()
                groups[current] = []
            else:
                if current not in groups:
                    groups[current] = []
                groups[current].append(line.lower())
    return groups


if __name__ == "__main__":
    keywords = []
    for words in read_groups("services.txt").values():
        keywords = keywords + words

    context_only = []
    context_words = []
    for name, words in read_groups("services_review.txt").items():
        if name.startswith("Short"):
            keywords = keywords + words
        elif name.startswith("Context only"):
            context_only = context_only + words
        elif name.startswith("Context words"):
            context_words = context_words + words

    official = read_allowlist("allowlist.txt")

    all_variants = {}
    for word in keywords:
        all_variants[word] = make_variants(word)
    print("Watching", len(keywords), "keywords +", len(context_only), "context-only words |", len(official), "official domains ignored")

    print()
    print("Test domains (made up):")
    TESTS = ["absheer-sa.com", "spl-express.help", "ajer3.example.com", "xn--bsher-login-xij.com",
             "sama-gov-sa.com", "sama-beauty.com", "madagascar-tours.com", "saudiarabia-news.com",
             "mobile.checmytrip.com", "login.absher.sa", "fakeabsher.sa"]
    for domain in TESTS:
        if is_official(domain, official):
            print("   official", domain)
            continue
        found = find_matches(to_latin(decode_domain(domain)), all_variants, context_only, context_words)
        if found:
            score, level, reasons = score_domain(domain, found)
            print("  ", level, "(" + str(score) + ")", domain)
        else:
            print("   clean", domain)
    print()

    print("Checking which log is fresh:")
    LOG, sth = pick_fresh_log()
    if LOG is None:
        print("STOP: no fresh log found. Radar will not pretend everything is fine.")
        exit()
    print("Using", LOG)
    print()
    end = sth["tree_size"] - 1

    connection = open_database()
    cursor = connection.cursor()
    row = cursor.execute("SELECT MAX(last_index) FROM runs WHERE log = ?", (LOG,)).fetchone()
    last_done = row[0]

    if last_done is None:
        position = end - MAX_PER_RUN + 1
        skipped = 0
        print("First run on this log: checking the newest", MAX_PER_RUN, "certificates ...")
    elif end - last_done > MAX_PER_RUN:
        position = end - MAX_PER_RUN + 1
        skipped = position - last_done - 1
        print("Too many new certificates since last run. Skipping", skipped, "and checking the newest", MAX_PER_RUN, "...")
    else:
        position = last_done + 1
        skipped = 0
        print("Continuing from where we stopped:", end - last_done, "new certificates ...")
    first_index = position

    suspects = {}
    checked = 0
    while position <= end:
        url = LOG + "get-entries?start=" + str(position) + "&end=" + str(end)
        entries = requests.get(url, timeout=30).json()["entries"]
        for entry in entries:
            for domain in get_domains(entry):
                domain = clean(domain)
                if domain.endswith(".gov.sa") or domain in suspects or is_official(domain, official):
                    continue
                latin = to_latin(decode_domain(domain))
                found = find_matches(latin, all_variants, context_only, context_words)
                if found:
                    suspects[domain] = found
            checked = checked + 1
        position = position + len(entries)

    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    new_in_db = 0
    for domain in suspects:
        score, level, reasons = score_domain(domain, suspects[domain])
        names = []
        for match in suspects[domain]:
            if arabic_name(match[0]) not in names:
                names.append(arabic_name(match[0]))
        cursor.execute(
            "INSERT OR IGNORE INTO domains (domain, first_seen, score, level, entities) VALUES (?, ?, ?, ?, ?)",
            (domain, now, score, level, " + ".join(names)),
        )
        new_in_db = new_in_db + cursor.rowcount

    cursor.execute(
        "INSERT INTO runs (run_at, log, first_index, last_index, checked, suspects, skipped) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (now, LOG, first_index, end, checked, len(suspects), skipped),
    )
    connection.commit()
    total = cursor.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
    connection.close()

    print()
    print("Checked", checked, "certificates")
    print("Suspicious domains:", len(suspects))
    for domain in suspects:
        score, level, reasons = score_domain(domain, suspects[domain])
        print("  ", level, "(" + str(score) + ")", domain)

    print("New domains saved:", new_in_db, "| Total in database:", total)

    write_report(suspects, checked)
    print()
    print("Arabic report saved to report.md")
