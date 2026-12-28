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


def t(key: str, lang: str = "hi", **values) -> str:
    return TEXT.get(lang, TEXT["en"]).get(key, key).format(**values)