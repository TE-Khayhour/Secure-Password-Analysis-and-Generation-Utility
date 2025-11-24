"""
Configuration constants for Password Generator application.
"""

# Window settings
WINDOW_WIDTH = 750
WINDOW_HEIGHT = 720

# Password generation defaults
DEFAULT_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Brute-force settings
DEFAULT_MAX_CRACK_LENGTH = 5
DEFAULT_CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789"
STATS_UPDATE_INTERVAL = 50000  # Update stats every N attempts

# L33t speak character substitutions
CHAR_SUBSTITUTIONS = {
    'a': ['@', '4'],
    'A': ['@', '4'],
    'e': ['3'],
    'E': ['3'],
    'i': ['1', '!'],
    'I': ['1', '!'],
    'o': ['0'],
    'O': ['0'],
    's': ['$', '5'],
    'S': ['$', '5'],
    'l': ['1', '|'],
    'L': ['1', '|'],
    't': ['7'],
    'T': ['7'],
    'g': ['9'],
    'G': ['9'],
    'b': ['8'],
    'B': ['8'],
    'z': ['2'],
    'Z': ['2'],
    'h': ['#'],
    'H': ['#'],
    'c': ['('],
    'C': ['('],
    'f': ['#'],
    'F': ['#']
}

# Try to import zxcvbn for advanced password strength analysis
try:
    from zxcvbn import zxcvbn
    ZXCVBN_AVAILABLE = True
except ImportError:
    ZXCVBN_AVAILABLE = False

