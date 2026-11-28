"""Brands commonly impersonated in phishing, their real domains, and look-alike detection."""
from __future__ import annotations

# brand keyword -> registered domains the brand really sends from
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"},
    "office365": {"microsoft.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "gmail.com"},
    "amazon": {"amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "facebookmail.com", "meta.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "vietcombank": {"vietcombank.com.vn"},
    "techcombank": {"techcombank.com.vn"},
}

FREEMAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.ru", "yandex.com",
}

# Characters attackers swap in to fool the eye: paypa1 -> paypal, rnicrosoft -> microsoft
_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a")]


def normalize(label: str) -> str:
    out = label.lower()
    for fake, real in _HOMOGLYPHS:
        out = out.replace(fake, real)
    return out


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike(registered: str) -> tuple[str, str] | None:
    """Return (brand, kind) if a registered domain imitates a brand, else None.

    kind: "homoglyph" (paypa1), "typo" (paypai, one or two letters off),
          "combo" (paypal-secure, dhl-delivery-notice).
    """
    label = registered.split(".")[0].lower()
    norm = normalize(label)
    tokens = set(norm.split("-"))
    for brand, real in BRANDS.items():
        if registered in real:
            return None  # the genuine domain
        if label == brand:
            continue     # same name on another TLD, e.g. paypal.net: checked by the sender rules
        if norm == brand:
            return brand, "homoglyph"
        if len(brand) >= 5 and 1 <= levenshtein(label, brand) <= 2 and len(label) >= len(brand) - 1:
            return brand, "typo"
        if brand in tokens or (len(brand) >= 6 and brand in norm):
            return brand, "combo"
    return None
