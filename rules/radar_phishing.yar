// radar_phishing.yar: YARA rules for the HTML of a page, as urlscan.io saw it.
// We never open the site ourselves: content.py runs these rules on urlscan's copy.
// meta strength: "strong" can count as proof, "weak" only raises the score.
// A page becomes phishing_suspected only with 2+ pieces of evidence, 1+ strong (watch.py).

rule card_form
{
    meta:
        strength = "strong"
        description = "Form that asks for bank card number and expiry date"
    strings:
        $input = "<input" nocase
        $card1 = "cvv" nocase
        $card2 = "cvc" nocase
        $card3 = "card_number" nocase
        $card4 = "cardnumber" nocase
        $card5 = "card-number" nocase
        $card6 = "cc_number" nocase
        $card7 = "رقم البطاقة"
        $exp1 = "expiry" nocase
        $exp2 = "expiration" nocase
        $exp3 = "exp_month" nocase
        $exp4 = "mm/yy" nocase
        $exp5 = "تاريخ الانتهاء"
    condition:
        $input and any of ($card*) and any of ($exp*)
}

rule telegram_exfil
{
    meta:
        strength = "strong"
        description = "Page code sends data to a Telegram bot"
    strings:
        $bot = "api.telegram.org/bot" nocase
        $send = "sendMessage?chat_id" nocase
    condition:
        any of them
}

rule id_and_otp_form
{
    meta:
        strength = "strong"
        description = "Form that asks for national ID or iqama AND a one-time code"
    strings:
        $input = "<input" nocase
        $id1 = "رقم الهوية"
        $id2 = "رقم الإقامة"
        $id3 = "national id" nocase
        $id4 = "iqama" nocase
        $otp1 = "رمز التحقق"
        $otp2 = "verification code" nocase
        $otp3 = "name=\"otp" nocase
        $otp4 = "one-time" nocase
    condition:
        $input and any of ($id*) and any of ($otp*)
}

rule id_form
{
    meta:
        strength = "weak"
        description = "Form that asks for national ID or iqama number"
    strings:
        $input = "<input" nocase
        $id1 = "رقم الهوية"
        $id2 = "رقم الإقامة"
        $id3 = "national id" nocase
        $id4 = "iqama" nocase
    condition:
        $input and any of ($id*)
}

rule fee_bait
{
    meta:
        strength = "weak"
        description = "Small fee story: delivery, customs or renewal fee"
    strings:
        $fee1 = "رسوم التوصيل"
        $fee2 = "رسوم الشحن"
        $fee3 = "رسوم جمركية"
        $fee4 = "delivery fee" nocase
        $fee5 = "customs fee" nocase
        $fee6 = "رسوم التجديد"
    condition:
        any of them
}

rule kit_files
{
    meta:
        strength = "weak"
        description = "File names that phishing kits often use for their steps"
    strings:
        $k1 = "sms.php" nocase
        $k2 = "otp.php" nocase
        $k3 = "card.php" nocase
        $k4 = "loading.php" nocase
        $k5 = "billing.php" nocase
        $k6 = "verify.php" nocase
    condition:
        2 of them
}

rule password_form
{
    meta:
        strength = "weak"
        description = "Login form with a password field (strong when the page also names a Saudi entity)"
    strings:
        $pw1 = "type=\"password\"" nocase
        $pw2 = "type='password'" nocase
        $pw3 = "type=password" nocase
    condition:
        any of them
}

rule apk_download
{
    meta:
        strength = "strong"
        description = "Page offers an Android app file (.apk) outside the official store"
    strings:
        $apk1 = ".apk\"" nocase
        $apk2 = ".apk'" nocase
        $apk3 = "application/vnd.android.package-archive" nocase
    condition:
        any of them
}

rule prize_refund_bait
{
    meta:
        strength = "weak"
        description = "Prize, refund or support money story"
    strings:
        $p1 = "استرداد"
        $p2 = "مبلغ مسترد"
        $p3 = "ربحت"
        $p4 = "جائزة"
        $p5 = "دعم مالي"
        $p6 = "refund" nocase
        $p7 = "you have won" nocase
    condition:
        any of them
}

rule account_suspension_bait
{
    meta:
        strength = "weak"
        description = "Urgent story: account will be stopped unless you update your data"
    strings:
        $s1 = "إيقاف الحساب"
        $s2 = "تحديث البيانات"
        $s3 = "سيتم إيقاف"
        $s4 = "account suspended" nocase
        $s5 = "update your information" nocase
    condition:
        any of them
}

rule investment_bait
{
    meta:
        strength = "weak"
        description = "Investment scam story: guaranteed daily profit, AI trading, invest a small amount"
    strings:
        $i1 = "أرباح يومية"
        $i2 = "ربح مضمون"
        $i3 = "أرباح مضمونة"
        $i4 = "استثمر بمبلغ"
        $i5 = "تداول بالذكاء الاصطناعي"
        $i6 = "guaranteed profit" nocase
        $i7 = "daily profit" nocase
        $i8 = "ai trading" nocase
    condition:
        any of them
}
