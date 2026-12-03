"""
Password Strength Checker
-------------------------
Evaluates a password on:
  * length
  * uppercase / lowercase letters
  * digits
  * special characters
  * common-password, repeated-character and sequence weaknesses
Then classifies it (Very Weak -> Very Strong) and gives feedback.
Uses only the Python standard library.
"""

import getpass
import re
import string

# A small sample of very common passwords (extend or load from a file for real use)
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "abc123", "letmein", "welcome", "admin", "iloveyou",
    "monkey", "dragon", "football", "login", "passw0rd", "india123", "test123",
}

SEQUENCES = [
    string.ascii_lowercase,
    string.digits,
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
]


def has_sequence(password: str, length: int = 4) -> bool:
    """True if the password contains an ascending/descending run like 'abcd' or '4321'."""
    pw = password.lower()
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - length + 1):
                if s[i:i + length] in pw:
                    return True
    return False


def evaluate_password(password: str) -> dict:
    """Return score (0-100), rating, passed checks and improvement tips."""
    score = 0
    tips = []
    passed = []

    # 1. Length (max 40 points)
    n = len(password)
    if n >= 16:
        score += 40
        passed.append("Excellent length (16+ characters)")
    elif n >= 12:
        score += 30
        passed.append("Good length (12+ characters)")
        tips.append("Use 16 or more characters for even better security.")
    elif n >= 8:
        score += 15
        tips.append("Make it at least 12 characters long.")
    else:
        tips.append("Too short - use at least 8 characters (12+ is recommended).")

    # 2. Character variety (15 points each, max 60)
    checks = [
        (r"[a-z]", "lowercase letters", "Add lowercase letters (a-z)."),
        (r"[A-Z]", "uppercase letters", "Add uppercase letters (A-Z)."),
        (r"\d", "numbers", "Add numbers (0-9)."),
        (r"[^A-Za-z0-9]", "special characters", "Add special characters (e.g. ! @ # $ % &)."),
    ]
    for pattern, name, tip in checks:
        if re.search(pattern, password):
            score += 15
            passed.append(f"Contains {name}")
        else:
            tips.append(tip)

    # 3. Penalties
    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
        tips.append("This is a very common password - attackers try it first. Pick something unique.")
    if re.search(r"(.)\1{2,}", password):
        score -= 10
        tips.append("Avoid repeating the same character 3+ times (e.g. 'aaa').")
    if has_sequence(password):
        score -= 10
        tips.append("Avoid sequences like 'abcd', '1234' or 'qwerty'.")
    if n > 0 and len(set(password)) < n / 2:
        score -= 10
        tips.append("Too many repeated characters - use more unique characters.")

    score = max(0, min(100, score))

    # 4. Classification
    if score < 30:
        rating = "Very Weak"
    elif score < 50:
        rating = "Weak"
    elif score < 70:
        rating = "Medium"
    elif score < 90:
        rating = "Strong"
    else:
        rating = "Very Strong"

    return {"score": score, "rating": rating, "passed": passed, "tips": tips}


def print_report(result: dict) -> None:
    bar_len = 20
    filled = result["score"] * bar_len // 100
    bar = "#" * filled + "-" * (bar_len - filled)

    print("\n" + "=" * 45)
    print(f" Strength : {result['rating']}")
    print(f" Score    : {result['score']}/100  [{bar}]")
    print("=" * 45)

    if result["passed"]:
        print("\nWhat you did well:")
        for item in result["passed"]:
            print(f"  [+] {item}")
    if result["tips"]:
        print("\nHow to improve:")
        for tip in result["tips"]:
            print(f"  [-] {tip}")
    else:
        print("\nGreat job! No improvements needed.")
    print()


def main() -> None:
    print("Password Strength Checker  (type 'q' to quit)")
    while True:
        try:
            # getpass hides the typed password; falls back to input() if unavailable
            password = getpass.getpass("\nEnter a password to check: ")
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye!")
            break
        if password.lower() == "q":
            print("Goodbye!")
            break
        if not password:
            print("Please enter a password.")
            continue
        print_report(evaluate_password(password))


if __name__ == "__main__":
    main()
