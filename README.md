# Advanced Random Password Generator

A dependency-free Python CLI for creating security-focused passwords. It uses
the standard-library `secrets` module, which is suitable for password
generation, rather than the predictable `random` module.

## Requirements

Python 3.10 or newer. No external packages are required.

## Features

- Cryptographically secure password generation
- Guaranteed inclusion of every enabled character category
- Uppercase, lowercase, digits, and optional symbols
- Custom symbol set, ambiguous-character exclusion, and no-repeat mode
- Batch generation
- Entropy estimates and plain or JSON output
- Interactive mode plus command-line flags
- Automated unit tests

## Quick start

```bash
python3 password_generator.py
python3 password_generator.py --length 16 --symbols --details
```

## Examples

```bash
# Generate five 20-character passwords with symbols and strength information.
python3 password_generator.py -l 20 -n 5 --symbols --details

# Generate a password without visually ambiguous characters.
python3 password_generator.py -l 16 --symbols --exclude-ambiguous

# Create a 12-character password whose characters are all different.
python3 password_generator.py -l 12 --symbols --no-repeat

# Produce password metadata for another program.
python3 password_generator.py -l 24 --symbols --json

# Restrict the policy to lowercase letters and digits.
python3 password_generator.py -l 16 --no-uppercase
```

Run `python3 password_generator.py --help` to see every option.

## Test

```bash
python3 -m unittest discover -s tests -v
```

## Security note

The entropy figure is an estimate of the generated password space; a website's
password policy, breaches, reuse, and phishing still affect real-world safety.
Use a password manager and never reuse passwords.
