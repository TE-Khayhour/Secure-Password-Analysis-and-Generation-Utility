"""
Password generation logic for creating random and personalized passwords.
"""
import secrets
import string
from typing import Optional
from config import CHAR_SUBSTITUTIONS, MAX_PASSWORD_LENGTH


def generate_random_password(length: int, use_upper: bool = True, use_lower: bool = True,
                            use_digits: bool = True, use_symbols: bool = True) -> Optional[str]:
    """Generate a secure random password.
    
    Args:
        length: Length of the password
        use_upper: Include uppercase letters
        use_lower: Include lowercase letters
        use_digits: Include digits
        use_symbols: Include symbols
        
    Returns:
        Generated password or None if invalid parameters
    """
    if length < 1 or length > MAX_PASSWORD_LENGTH:
        return None
    
    pool = ""
    if use_upper: pool += string.ascii_uppercase
    if use_lower: pool += string.ascii_lowercase
    if use_digits: pool += string.digits
    if use_symbols: pool += string.punctuation
    
    if not pool:
        return None
    
    password = ''.join(secrets.choice(pool) for _ in range(length))
    return password


def generate_personalized_password(name: str = "", year: str = "", favorite: str = "",
                                  shuffle_order: bool = True, apply_substitutions: bool = True,
                                  allow_reversals: bool = True, add_symbols: bool = True) -> Optional[str]:
    """Generate a personalized password from user information.
    
    Args:
        name: Name or nickname
        year: Year or number
        favorite: Favorite word
        shuffle_order: Randomly shuffle component order
        apply_substitutions: Apply l33t speak substitutions
        allow_reversals: Allow component reversals
        add_symbols: Add random symbols
        
    Returns:
        Generated password or None if no input provided
    """
    # Validate inputs
    if not name and not year and not favorite:
        return None
    
    # Replace spaces with random special characters
    name = replace_spaces_with_specials(name)
    year = replace_spaces_with_specials(year)
    favorite = replace_spaces_with_specials(favorite)
    
    # Collect non-empty components
    components = [comp for comp in [name, year, favorite] if comp]
    
    # Apply shuffling if enabled
    if shuffle_order:
        components = shuffle_components(components)
    
    # Apply reversals if enabled
    if allow_reversals:
        components = apply_random_reversals(components)
    
    # Combine components
    password = ''.join(components)
    
    # Apply character substitutions if enabled
    if apply_substitutions:
        password = apply_character_substitutions(password)
    
    # Add random symbols if enabled
    if add_symbols:
        password = add_random_symbols_to_password(password)
    
    # Randomize case
    password = randomize_case(password)
    
    return password


def shuffle_components(components: list) -> list:
    """Randomly shuffle the order of password components."""
    shuffled = []
    remaining = components.copy()
    
    while remaining:
        idx = secrets.randbelow(len(remaining))
        shuffled.append(remaining.pop(idx))
    
    return shuffled


def replace_spaces_with_specials(text: str) -> str:
    """Replace spaces in text with random special characters."""
    if not text:
        return text
    
    replacements = ['_', '-', '.']
    result = ""
    for char in text:
        if char == ' ':
            result += secrets.choice(replacements)
        else:
            result += char
    
    return result


def apply_random_reversals(components: list) -> list:
    """Randomly reverse some components."""
    return [comp[::-1] if secrets.randbelow(2) else comp for comp in components]


def apply_character_substitutions(password: str) -> str:
    """Apply l33t speak character substitutions."""
    result = ""
    for char in password:
        # 70% chance to substitute if character has a substitution
        if char in CHAR_SUBSTITUTIONS and secrets.randbelow(10) < 7:
            options = CHAR_SUBSTITUTIONS[char]
            result += secrets.choice(options)
        else:
            result += char
    return result


def add_random_symbols_to_password(password: str) -> str:
    """Add random symbols at strategic positions."""
    symbols = "!@#$%&*"
    num_symbols = secrets.randbelow(3) + 1
    
    password_list = list(password)
    for _ in range(num_symbols):
        symbol = secrets.choice(symbols)
        pos = secrets.randbelow(len(password_list) + 1)
        password_list.insert(pos, symbol)
    
    return ''.join(password_list)


def randomize_case(password: str) -> str:
    """Randomly vary the case of alphabetic characters."""
    result = ""
    for char in password:
        if char.isalpha():
            if secrets.randbelow(2):
                result += char.swapcase()
            else:
                result += char
        else:
            result += char
    return result


def estimate_pool_size(password: str) -> int:
    """Estimate the character pool size used in a password."""
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    
    pool_size = 0
    if has_lower: pool_size += 26
    if has_upper: pool_size += 26
    if has_digit: pool_size += 10
    if has_symbol: pool_size += 32
    
    return pool_size if pool_size > 0 else 1


def apply_password_improvements(password: str) -> str:
    """Apply improvements to a weak password."""
    improved = password
    
    # 1. Ensure minimum length of 12
    if len(improved) < 12:
        additional_chars = 12 - len(improved)
        improved += ''.join(secrets.choice(string.ascii_letters + string.digits + string.punctuation)
                          for _ in range(additional_chars))
    
    # 2. Add missing character types
    has_lower = any(c.islower() for c in improved)
    has_upper = any(c.isupper() for c in improved)
    has_digit = any(c.isdigit() for c in improved)
    has_symbol = any(c in string.punctuation for c in improved)
    
    if not has_lower:
        improved += secrets.choice(string.ascii_lowercase)
    if not has_upper:
        improved += secrets.choice(string.ascii_uppercase)
    if not has_digit:
        improved += secrets.choice(string.digits)
    if not has_symbol:
        improved += secrets.choice("!@#$%^&*")
    
    # 3. Insert random characters at random positions
    improved_list = list(improved)
    for _ in range(2):
        pos = secrets.randbelow(len(improved_list) + 1)
        char = secrets.choice(string.ascii_letters + string.digits + string.punctuation)
        improved_list.insert(pos, char)
    
    return ''.join(improved_list)


def generate_strong_password(length: int = 16) -> str:
    """Generate a completely new strong password."""
    # Ensure at least one of each type
    password_chars = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation)
    ]
    
    # Fill the rest with random characters from all types
    all_chars = string.ascii_letters + string.digits + string.punctuation
    password_chars.extend(secrets.choice(all_chars) for _ in range(length - 4))
    
    # Shuffle to avoid predictable pattern
    secrets.SystemRandom().shuffle(password_chars)
    
    return ''.join(password_chars)

