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

TEXT["en"].update({
    "panic": "You are safe. Browsers are closed. Do not pay or share anything. Call your family or 1930. Do not restore old tabs.",
    "otp": "Is this an OTP? Never share it with anyone.",
    "fake_link": "Warning: the copied link looks fake. Do not open it.",
    "startup": "A new program will start with Windows: {name}",
})
TEXT["hi"].update({
    "panic": "आप सुरक्षित हैं। ब्राउज़र बंद कर दिए गए हैं। कोई पेमेंट न करें और कुछ न बताएं। घर वालों को या 1930 पर फ़ोन करें। पुराने टैब दोबारा न खोलें।",
    "otp": "क्या यह OTP है? इसे किसी को न बताएं।",
    "fake_link": "सावधान: कॉपी किया गया लिंक नकली लगता है। इसे न खोलें।",
    "startup": "Windows के साथ एक नया प्रोग्राम चलेगा: {name}",
})

TEXT["en"].update({"health": "Warning: Windows {name} is turned off."})
TEXT["hi"].update({"health": "सावधान: Windows {name} बंद है।"})

def t(key: str, lang: str = "hi", **values) -> str:
    return TEXT.get(lang, TEXT["en"]).get(key, key).format(**values)