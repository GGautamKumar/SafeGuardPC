"""Hindi and English text."""
TEXT = {
    "en": {
        "eye_break": "Rest your eyes: look at something 20 feet away for 20 seconds.",
        "app_closed": "{name} is blocked and has been closed.",
        "limit_reached": "Today's time limit for {name} is over.",
        "bedtime": "Bedtime: the internet has been turned off.",
    },
    "hi": {
        "eye_break": "आँखों को आराम दें: 20 सेकंड तक 20 फ़ुट दूर देखें।",
        "app_closed": "{name} ब्लॉक है, इसलिए बंद कर दिया गया है।",
        "limit_reached": "{name} का आज का समय पूरा हो गया है।",
        "bedtime": "सोने का समय: इंटरनेट बंद कर दिया गया है।",
    },
}


TEXT["en"].update({
    "pay_title": "Payment page detected",
    "pay_warning": "Stop and think. Is someone on a call or message asking you to pay? Never share an OTP or PIN.",
    "pay_wait": "Please wait {seconds} seconds",
    "pay_enter": "Enter parent password",
    "pay_unlock": "Unlock",
    "pay_cancel": "Cancel payment",
    "pay_wrong": "Wrong password, or too many attempts. Try again later.",
})
TEXT["hi"].update({
    "pay_title": "पेमेंट पेज मिला है",
    "pay_warning": "रुकिए और सोचिए। क्या कोई कॉल या मैसेज पर पैसे भेजने को कह रहा है? OTP या PIN किसी को न बताएं।",
    "pay_wait": "कृपया {seconds} सेकंड रुकें",
    "pay_enter": "पेरेंट पासवर्ड डालें",
    "pay_unlock": "अनलॉक करें",
    "pay_cancel": "पेमेंट रद्द करें",
    "pay_wrong": "गलत पासवर्ड, या बहुत ज़्यादा कोशिशें। बाद में दोबारा करें।",
})


def t(key: str, lang: str = "hi", **values) -> str:
    return TEXT.get(lang, TEXT["en"]).get(key, key).format(**values)