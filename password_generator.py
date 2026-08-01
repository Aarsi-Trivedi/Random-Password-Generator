"""A dependency-free, security-focused command-line password generator."""

from __future__ import annotations

import argparse
import json
import math
import secrets
import string
from dataclasses import dataclass

DEFAULT_SYMBOLS = "!@#$%^&*_-+="
AMBIGUOUS_CHARACTERS = "0O1lI|"


@dataclass(frozen=True)
class PasswordPolicy:
    """The character categories a generated password must include."""

    uppercase: bool = True
    lowercase: bool = True
    digits: bool = True
    symbols: bool = False
    symbol_characters: str = DEFAULT_SYMBOLS
    exclude_ambiguous: bool = False
    no_repeat: bool = False

    def character_groups(self) -> list[str]:
        """Return the enabled character groups after policy filtering."""
        if self.symbols and any(character.isalnum() for character in self.symbol_characters):
            raise ValueError("The custom symbol set may not contain letters or digits.")
        unique_symbols = "".join(dict.fromkeys(self.symbol_characters))
        candidates = (
            (self.uppercase, string.ascii_uppercase),
            (self.lowercase, string.ascii_lowercase),
            (self.digits, string.digits),
            (self.symbols, unique_symbols),
        )
        groups = [characters for enabled, characters in candidates if enabled]
        if self.exclude_ambiguous:
            groups = ["".join(ch for ch in group if ch not in AMBIGUOUS_CHARACTERS) for group in groups]
        if not groups:
            raise ValueError("Enable at least one character category.")
        if any(not group for group in groups):
            raise ValueError("A selected character category has no usable characters.")
        return groups


def generate_password(length: int, policy: PasswordPolicy | None = None) -> str:
    """Generate a password that includes at least one character per enabled group."""
    policy = policy or PasswordPolicy()
    groups = policy.character_groups()
    if length < len(groups):
        raise ValueError(f"Password length must be at least {len(groups)} for the selected policy.")

    alphabet = "".join(groups)
    if policy.no_repeat and length > len(alphabet):
        raise ValueError("No-repeat passwords cannot be longer than the available character set.")

    password = [secrets.choice(group) for group in groups]
    if policy.no_repeat:
        available = [character for character in alphabet if character not in password]
        password.extend(secrets.SystemRandom().sample(available, length - len(password)))
    else:
        password.extend(secrets.choice(alphabet) for _ in range(length - len(password)))
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


def estimate_entropy(length: int, alphabet_size: int) -> float:
    """Estimate entropy in bits for a uniformly selected password space."""
    return length * math.log2(alphabet_size) if alphabet_size > 1 else 0.0


def strength_label(entropy_bits: float) -> str:
    """Return a human-friendly strength label for an entropy estimate."""
    if entropy_bits < 36:
        return "weak"
    if entropy_bits < 60:
        return "reasonable"
    if entropy_bits < 80:
        return "strong"
    return "very strong"


def password_details(password: str, policy: PasswordPolicy) -> dict[str, object]:
    """Build safe metadata to accompany a generated password."""
    alphabet_size = len("".join(policy.character_groups()))
    entropy = estimate_entropy(len(password), alphabet_size)
    return {
        "password": password,
        "length": len(password),
        "alphabet_size": alphabet_size,
        "estimated_entropy_bits": round(entropy, 1),
        "strength": strength_label(entropy),
    }


def prompt_for_length(minimum: int) -> int:
    """Keep asking until the user provides a length allowed by the policy."""
    while True:
        response = input(f"Password length (minimum {minimum}): ").strip()
        try:
            length = int(response)
            if length >= minimum:
                return length
        except ValueError:
            pass
        print(f"Please enter a whole number of at least {minimum}.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate strong passwords using Python's cryptographic secrets module."
    )
    parser.add_argument("-l", "--length", type=int, help="password length (prompts if omitted)")
    parser.add_argument("-n", "--count", type=int, default=1, help="number of passwords to generate")
    parser.add_argument("-s", "--symbols", action="store_true", help="include special characters")
    parser.add_argument("--symbol-set", default=DEFAULT_SYMBOLS, help="symbols to use with --symbols")
    parser.add_argument("--no-uppercase", action="store_true", help="exclude uppercase letters")
    parser.add_argument("--no-lowercase", action="store_true", help="exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true", help="exclude digits")
    parser.add_argument("--exclude-ambiguous", action="store_true", help="exclude 0, O, 1, l, I, and |")
    parser.add_argument("--no-repeat", action="store_true", help="do not repeat any character")
    parser.add_argument("--details", action="store_true", help="show estimated entropy and strength")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON output")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.count < 1:
        parser.error("--count must be at least 1.")

    policy = PasswordPolicy(
        uppercase=not args.no_uppercase,
        lowercase=not args.no_lowercase,
        digits=not args.no_digits,
        symbols=args.symbols,
        symbol_characters=args.symbol_set,
        exclude_ambiguous=args.exclude_ambiguous,
        no_repeat=args.no_repeat,
    )
    try:
        minimum = len(policy.character_groups())
        length = args.length if args.length is not None else prompt_for_length(minimum)
        passwords = [generate_password(length, policy) for _ in range(args.count)]
        details = [password_details(password, policy) for password in passwords]
    except ValueError as error:
        parser.error(str(error))

    if args.json:
        print(json.dumps(details, indent=2))
    elif args.details:
        for item in details:
            print(f"{item['password']}  |  {item['estimated_entropy_bits']} bits  |  {item['strength']}")
    else:
        print("\n".join(passwords))


if __name__ == "__main__":
    main()
