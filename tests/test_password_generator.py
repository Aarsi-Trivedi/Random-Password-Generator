import string
import unittest

from password_generator import (
    AMBIGUOUS_CHARACTERS,
    PasswordPolicy,
    estimate_entropy,
    generate_password,
    password_details,
    strength_label,
)


class GeneratePasswordTests(unittest.TestCase):
    def test_requested_length_is_preserved(self):
        self.assertEqual(len(generate_password(16)), 16)

    def test_default_password_contains_each_required_category(self):
        password = generate_password(12)
        self.assertTrue(any(character in string.ascii_uppercase for character in password))
        self.assertTrue(any(character in string.ascii_lowercase for character in password))
        self.assertTrue(any(character in string.digits for character in password))

    def test_symbols_are_included_when_requested(self):
        policy = PasswordPolicy(symbols=True)
        password = generate_password(12, policy)
        self.assertTrue(any(character in policy.symbol_characters for character in password))

    def test_can_use_a_lowercase_only_policy(self):
        policy = PasswordPolicy(uppercase=False, digits=False)
        password = generate_password(10, policy)
        self.assertTrue(password.islower())

    def test_ambiguous_characters_can_be_excluded(self):
        policy = PasswordPolicy(symbols=True, exclude_ambiguous=True)
        password = generate_password(64, policy)
        self.assertFalse(any(character in AMBIGUOUS_CHARACTERS for character in password))

    def test_no_repeat_policy_makes_characters_unique(self):
        password = generate_password(20, PasswordPolicy(no_repeat=True))
        self.assertEqual(len(password), len(set(password)))

    def test_too_short_lengths_are_rejected(self):
        with self.assertRaises(ValueError):
            generate_password(2)

    def test_no_repeat_length_cannot_exceed_alphabet(self):
        with self.assertRaises(ValueError):
            generate_password(63, PasswordPolicy(no_repeat=True))

    def test_custom_symbol_set_must_not_overlap_letters_or_digits(self):
        with self.assertRaises(ValueError):
            generate_password(12, PasswordPolicy(symbols=True, symbol_characters="!a"))

    def test_strength_helpers(self):
        self.assertEqual(estimate_entropy(10, 2), 10.0)
        self.assertEqual(strength_label(20), "weak")
        self.assertEqual(strength_label(90), "very strong")

    def test_details_include_expected_metadata(self):
        policy = PasswordPolicy()
        details = password_details(generate_password(12, policy), policy)
        self.assertEqual(details["length"], 12)
        self.assertIn("estimated_entropy_bits", details)
        self.assertIn("strength", details)


if __name__ == "__main__":
    unittest.main()
