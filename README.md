# Secure Password Analysis and Generation Utility

A comprehensive GUI-based password security tool built with Python and Tkinter. This application provides secure password generation, advanced strength analysis using the zxcvbn library, real-time cracking time estimates, and educational brute-force demonstrations to help users understand password security.

## ✨ Features

### 🔐 Password Generation

#### Random Password Generation
Create cryptographically secure random passwords with:
- **Customizable length**: 1-128 characters
- **Character type selection**: Uppercase, lowercase, digits, symbols
- **Bulk generation**: Generate 1-100+ passwords at once
- **Real-time strength analysis**: Instant feedback on password strength
- **Multiple export options**: Plain text or detailed reports

#### Personalized Password Generation
Create memorable yet secure passwords from personal information:
- **Input components**: Name/nickname, year/number, favorite word
- **L33t speak substitutions**: Automatic character replacements (a→@, e→3, i→1, etc.)
- **Component shuffling**: Randomize the order of password components
- **Reversals**: Randomly reverse some components for added security
- **Random symbol insertion**: Strategic placement of special characters
- **Case randomization**: Mix uppercase and lowercase unpredictably

### 📊 Password Strength Analysis

- **zxcvbn Integration**: Industry-standard password strength estimation
- **Detailed Metrics**: 
  - Entropy calculation
  - Crack time estimates (online throttled, offline slow/fast hashing)
  - Character composition analysis
- **Pattern Detection**: Identifies common patterns, dictionary words, and weaknesses
- **Actionable Feedback**: Specific suggestions for password improvement
- **Batch Analysis**: Import and analyze multiple passwords from files
- **Visual Indicators**: Color-coded strength categories (Very Weak to Very Strong)
- **Score System**: 0-4 rating based on zxcvbn analysis

### 🔨 Password Testing & Improvement

#### Brute-Force Demo (Educational)
- **Customizable character set**: Define which characters to test
- **Max length configuration**: Set maximum password length to attempt
- **Real-time progress tracking**: See attempts, speed, and elapsed time
- **Auto-detection**: Automatically detect password length and character set
- **Password visibility toggle**: Show/hide passwords for security

#### Password Improvement Tools
- **Automatic strengthening**: Convert weak passwords to strong ones
- **Batch processing**: Improve multiple weak passwords simultaneously
- **Before/after comparison**: Side-by-side analysis of improvements
- **Smart suggestions**: Apply length increases, character diversity, and entropy

### 💾 Export Capabilities

- **Password Only**: Plain text list of passwords (one per line)
- **Full Reports**: Detailed analysis with metadata, timestamps, and security notes
- **Batch Export**: Export all generated passwords with strength metrics
- **Comparison Reports**: Before/after analysis for improved passwords

## 🛠️ Installation

### Prerequisites

- Python 3.7 or higher
- pip (Python package installer)

### Setup Instructions

1. **Clone or download the repository**
```bash
git clone <repository-url>
cd PY_FOR_FUND
```

2. **Create a virtual environment (recommended)**
```bash
# Create virtual environment
python -m venv venv

# Activate on Windows
venv\Scripts\activate

# Activate on Linux/Mac
source venv/bin/activate
```

3. **Install required dependencies**
```bash
pip install zxcvbn
```

The `tkinter` module is usually included with Python. If you encounter issues, install it via your system package manager.

## 🚀 Usage

### Running the Application

Simply run the main script:
```bash
python main.py
```

### Quick Start Guide

#### 1. Generate Random Passwords

1. Launch the application
2. On the **Generator** tab, select **"Random Password"** mode
3. Set your desired password length (default: 12 characters)
4. Check/uncheck character types (uppercase, lowercase, digits, symbols)
5. Click **"Generate"** or use quick buttons (1, 3, 10, 20) for multiple passwords
6. Select your preferred password from the list
7. Click **"Copy"** to copy to clipboard or **"Export"** to save to file

#### 2. Create Personalized Passwords

1. Select **"Personalized Password"** mode
2. Enter at least one of:
   - Name/Nickname
   - Year/Number
   - Favorite Word
3. Configure transformation options:
   - Shuffle component order
   - Apply character substitutions (l33t speak)
   - Allow component reversals
   - Add random symbols
4. Click **"Generate"** to create variations
5. Select and use your preferred password

#### 3. Analyze Password Strength

1. Switch to the **"Password Testing & Cracking"** tab
2. Enter a password in the **"Password to analyze"** field
3. Click **"Analyze"** to see detailed metrics:
   - Strength category and score (0-4)
   - Estimated crack times for different scenarios
   - Detected patterns and weaknesses
   - Specific improvement suggestions
4. For weak passwords (score ≤2):
   - Click **"Help Me Improve This Password"** for automatic enhancement
   - Click **"Generate Strong Password"** to create a new secure password

#### 4. Batch Password Analysis

1. In the **"Password Testing & Cracking"** tab
2. Click **"📁 Import File"**
3. Select a text file with passwords (one per line)
4. View summary statistics and detailed analysis
5. Export results or improve weak passwords in bulk

#### 5. Brute-Force Testing (Educational)

⚠️ **For Educational Purposes Only**

1. Enter a target password to test
2. Click **"🔍 Auto"** to automatically detect settings, or manually set:
   - Max length to brute-force
   - Character set to use
3. Click **"Start Brute-Force"** to begin simulation
4. Watch real-time statistics (attempts, speed, elapsed time)
5. Click **"Stop"** to halt the process

**Note**: Even short passwords with simple character sets can take considerable time!

## 📂 Project Structure

```
PY_FOR_FUND/
├── main.py                  # Application entry point
├── gui_app.py              # Main GUI application (2131 lines)
├── config.py               # Configuration constants and settings
├── password_generator.py   # Password generation logic
├── password_analyzer.py    # Strength analysis and zxcvbn integration
├── brute_force.py         # Brute-force demonstration logic
├── venv/                  # Virtual environment (if created)
└── README.md              # This file
```

### Module Descriptions

- **main.py**: Entry point that initializes the Tkinter window and launches the application
- **gui_app.py**: Contains the `PasswordApp` class with all UI components and event handlers
- **config.py**: Configuration constants including window dimensions, defaults, and l33t speak substitutions
- **password_generator.py**: Core password generation functions for both random and personalized modes
- **password_analyzer.py**: Password strength calculation using entropy and zxcvbn
- **brute_force.py**: Brute-force demonstration logic (if separated from gui_app.py)

## 🔒 Security Features

### Cryptographically Secure
- Uses Python's `secrets` module for all random operations
- Provides cryptographically strong random number generation
- Suitable for generating passwords and security tokens

### Privacy Focused
- **No password storage**: All operations performed in memory
- **No network communication**: Fully offline application
- **No logging**: Passwords are never written to logs
- **User control**: All exports are user-initiated and saved to user-chosen locations

### Educational Security Testing
- Brute-force demo includes clear warnings
- Designed to demonstrate password security concepts
- Real-time metrics show the importance of strong passwords
- Helps users understand attack scenarios

### Industry-Standard Analysis
- zxcvbn library (used by Dropbox, 1Password, and others)
- Realistic crack time estimates
- Pattern matching for common weaknesses
- Dictionary and sequence detection

## ⚠️ Important Disclaimer

### Educational Purposes Only

This tool is designed for **EDUCATIONAL AND PERSONAL USE ONLY**. The brute-force functionality is included to demonstrate password security concepts and help users understand the importance of strong passwords.

### Legal Warning

**UNAUTHORIZED PASSWORD CRACKING IS ILLEGAL**

- Never attempt to crack passwords you don't own
- Always obtain explicit permission before testing password security
- Unauthorized access to computer systems is a crime in most jurisdictions
- This tool is NOT intended for malicious purposes

### Liability

The authors and contributors of this project are not responsible for any misuse of this software. By using this tool, you agree to use it responsibly and legally.

## 📋 Requirements

### Python Dependencies

```
Python >= 3.7
tkinter (usually included with Python)
zxcvbn >= 4.4.0 (recommended for strength analysis)
```

### System Requirements

- **Operating System**: Windows, macOS, or Linux
- **RAM**: 256 MB minimum
- **Display**: 800x600 resolution or higher
- **Python**: 3.7+ with tkinter support

### Optional Dependencies

- **zxcvbn**: Required for advanced password strength analysis. Without it, the application will fall back to basic entropy calculations.

Install with:
```bash
pip install zxcvbn
```

## 🎨 User Interface

### Design Features

- **Clean tabbed interface**: Separate tabs for generation and testing
- **Scrollable password lists**: View and select from multiple generated passwords
- **Color-coded strength indicators**:
  - 🔴 Red: Very Weak
  - 🟠 Orange: Weak
  - 🔵 Blue: Fair
  - 🟣 Purple: Strong
  - 🟢 Dark Green: Very Strong
- **Password visibility toggles**: Show/hide sensitive passwords with eye icon (👁/🙈)
- **Responsive design**: Fixed 750x720 window, centered on screen
- **Real-time feedback**: Instant strength analysis as you generate passwords

### Keyboard Shortcuts

The application supports standard GUI shortcuts:
- **Ctrl+C**: Copy selected text
- **Ctrl+V**: Paste text
- **Tab**: Navigate between fields
- **Enter**: Activate focused button

## 💡 Password Security Best Practices

### Creating Strong Passwords

1. **Length Matters**: Use at least 12 characters (16+ recommended)
2. **Diversity**: Include uppercase, lowercase, digits, and symbols
3. **Avoid Patterns**: No dictionary words, sequences (abc, 123), or repetitions
4. **No Personal Info**: Avoid names, birthdays, addresses, or other personal data
5. **Unique Passwords**: Use a different password for each account
6. **Password Manager**: Consider using a password manager to store passwords securely

### Common Password Mistakes

❌ **Avoid:**
- Common passwords (password123, qwerty, admin)
- Simple substitutions (Password1!)
- Keyboard patterns (asdfgh, qazwsx)
- Short passwords (< 8 characters)
- Reusing passwords across sites

✅ **Prefer:**
- Long, random passwords
- Unique passwords per account
- Password manager storage
- Two-factor authentication where available

### Understanding Crack Times

The application shows crack time estimates for different scenarios:

- **Online (throttled)**: Realistic web service with rate limiting
- **Online (unthrottled)**: Fast online attack without protection
- **Offline (slow hash)**: Attacker with password hash, using bcrypt/scrypt
- **Offline (fast hash)**: Attacker with weak hash (MD5/SHA1)

**Key Insight**: A password that takes "centuries" to crack offline is considered very strong!

## 🔧 Configuration

### Modifying Settings

Edit `config.py` to customize:

```python
# Window dimensions
WINDOW_WIDTH = 750
WINDOW_HEIGHT = 720

# Password defaults
DEFAULT_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128

# Brute-force settings
DEFAULT_MAX_CRACK_LENGTH = 5
DEFAULT_CHARSET = "abcdefghijklmnopqrstuvwxyz0123456789"
STATS_UPDATE_INTERVAL = 50000

# L33t speak substitutions
CHAR_SUBSTITUTIONS = {
    'a': ['@', '4'],
    'e': ['3'],
    # ... customize as needed
}
```

## 🐛 Troubleshooting

### Common Issues

**"tkinter not found" error**

Solution (Ubuntu/Debian):
```bash
sudo apt-get install python3-tk
```

**"zxcvbn not available" warning**

Solution:
```bash
pip install zxcvbn
```
The app will work without zxcvbn but with reduced functionality.

**Application doesn't start**

1. Verify Python version: `python --version` (should be 3.7+)
2. Check all files are present in the directory
3. Try running with: `python -m main`

**Brute-force is very slow**

This is expected! Even short passwords take time to crack. This demonstrates why strong passwords are important. Consider:
- Using shorter max length
- Reducing character set size
- Using the "Auto-detect" feature for testing

## 🤝 Contributing

Contributions are welcome! Here's how you can help:

### Reporting Bugs

1. Check if the bug has already been reported
2. Create a detailed issue with:
   - Steps to reproduce
   - Expected vs actual behavior
   - Python version and OS
   - Error messages or screenshots

### Suggesting Features

1. Open an issue describing the feature
2. Explain the use case and benefits
3. Be open to discussion and feedback

### Submitting Code

1. Fork the repository
2. Create a feature branch
3. Make your changes with clear commit messages
4. Test thoroughly
5. Submit a pull request with description

### Code Style

- Follow PEP 8 guidelines
- Include docstrings for functions
- Add comments for complex logic
- Keep functions focused and modular

## 📝 License

This project is provided for educational purposes. Feel free to use, modify, and distribute for learning and personal use. Please use responsibly and ethically.

## 🙏 Acknowledgments

- **zxcvbn**: Password strength estimation by Dropbox
- **Python Secrets Module**: Cryptographically secure random generation
- **Tkinter**: Python's standard GUI library

## 📞 Support

If you encounter issues or have questions:

1. Check this README for solutions
2. Review existing issues in the repository
3. Create a new issue with detailed information

## 📚 Additional Resources

### Learn More About Password Security

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [NIST Password Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [How Secure Is My Password?](https://www.security.org/how-secure-is-my-password/)

### Related Projects

- [zxcvbn](https://github.com/dropbox/zxcvbn) - Low-budget password strength estimation
- [Password Strength Meter](https://github.com/nowsecure/owasp-password-strength-test)

---

**Remember: Strong passwords are your first line of defense in cybersecurity!** 🔐

*Stay secure, stay informed!*

