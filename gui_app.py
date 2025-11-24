"""
GUI Application for Secure Password Analysis and Generation Utility.
"""
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import secrets
import string
import time
import itertools
from threading import Thread, Event
from typing import Optional
import math
from datetime import datetime

from config import *
from password_generator import estimate_pool_size
from password_analyzer import calculate_password_strength

class PasswordApp:
    """Main application class for password security analysis and generation."""
    
    def __init__(self, root: tk.Tk):
        """Initialize the application.
        
        Args:
            root: The root tkinter window
        """
        self.root = root
        self.root.title("Secure Password Analysis and Generation Utility")
        self.root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        self.root.resizable(False, False)
        
        # Center the window on screen
        self.root.update_idletasks()
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        x = (screen_width - WINDOW_WIDTH) // 2
        y = (screen_height - WINDOW_HEIGHT) // 2
        self.root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}+{x}+{y}")

        # Main container frame for better centering
        main_container = ttk.Frame(root)
        main_container.pack(fill="both", expand=True, padx=20, pady=15)

        # Notebook (tabs)
        self.notebook = ttk.Notebook(main_container)
        self.notebook.pack(fill="both", expand=True)

        self.gen_frame = ttk.Frame(self.notebook, padding="15")
        self.crack_frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(self.gen_frame, text="Generator")
        self.notebook.add(self.crack_frame, text="Password Testing & Cracking")

        self._build_generator()
        self._build_cracker()

        # Thread-safe event to stop the cracking thread
        self.stop_event = Event()
        
        # Store generated passwords for bulk export
        self.generated_passwords = []
    
    def _safe_gui_update(self, func, *args):
        """Safely update GUI from worker thread."""
        try:
            if hasattr(self, 'root') and self.root.winfo_exists():
                self.root.after(0, func, *args)
        except (tk.TclError, AttributeError):
            pass  # Window closed or not initialized, ignore

    
    # -------------------------- GENERATOR TAB -------------------------- #
   
    def _build_generator(self) -> None:
        """Build the password generator tab interface."""
        # Configure grid columns for centering
        self.gen_frame.columnconfigure(0, weight=1)
        self.gen_frame.columnconfigure(1, weight=1)
        
        current_row = 0
        
        # Mode selection
        ttk.Label(self.gen_frame, text="Password Type:", font=("Arial", 10, "bold")).grid(
            row=current_row, column=0, columnspan=2, padx=10, pady=(5, 2))
        current_row += 1
        
        self.gen_mode = tk.StringVar(value="random")
        ttk.Radiobutton(self.gen_frame, text="Random Password", variable=self.gen_mode, 
                       value="random", command=self._toggle_generator_mode).grid(
            row=current_row, column=0, sticky="w", padx=30)
        ttk.Radiobutton(self.gen_frame, text="Personalized Password", variable=self.gen_mode, 
                       value="personalized", command=self._toggle_generator_mode).grid(
            row=current_row, column=1, sticky="w", padx=10)
        current_row += 1
        
        # Separator
        ttk.Separator(self.gen_frame, orient="horizontal").grid(
            row=current_row, column=0, columnspan=2, sticky="ew", padx=10, pady=8)
        current_row += 1
        
        # Random password options frame
        self.random_frame = ttk.Frame(self.gen_frame)
        self.random_frame.grid(row=current_row, column=0, columnspan=2, sticky="ew")
        self._build_random_generator(self.random_frame)
        
        # Personalized password options frame
        self.personalized_frame = ttk.Frame(self.gen_frame)
        self.personalized_frame.grid(row=current_row, column=0, columnspan=2, sticky="ew")
        self._build_personalized_generator(self.personalized_frame)
        current_row += 1
        
        # Generate buttons with custom count
        gen_btn_frame = ttk.Frame(self.gen_frame)
        gen_btn_frame.grid(row=current_row, column=0, columnspan=2, pady=12)
        
        # Label and input for custom count
        ttk.Label(gen_btn_frame, text="Generate:").pack(side="left", padx=5)
        self.gen_count_var = tk.StringVar(value="5")
        count_entry = ttk.Entry(gen_btn_frame, textvariable=self.gen_count_var, width=5)
        count_entry.pack(side="left", padx=3)
        ttk.Label(gen_btn_frame, text="passwords").pack(side="left", padx=3)
        
        # Generate button
        ttk.Button(gen_btn_frame, text="Generate", command=self.generate_custom, width=10).pack(side="left", padx=8)
        
        # Quick access buttons
        ttk.Label(gen_btn_frame, text="|").pack(side="left", padx=5)
        ttk.Label(gen_btn_frame, text="Quick:").pack(side="left", padx=3)
        ttk.Button(gen_btn_frame, text="1", command=lambda: self.generate_multiple(1), width=3).pack(side="left", padx=2)
        ttk.Button(gen_btn_frame, text="3", command=lambda: self.generate_multiple(3), width=3).pack(side="left", padx=2)
        ttk.Button(gen_btn_frame, text="10", command=lambda: self.generate_multiple(10), width=3).pack(side="left", padx=2)
        ttk.Button(gen_btn_frame, text="20", command=lambda: self.generate_multiple(20), width=3).pack(side="left", padx=2)
        current_row += 1
        
        # Separator
        ttk.Separator(self.gen_frame, orient="horizontal").grid(
            row=current_row, column=0, columnspan=2, sticky="ew", padx=10, pady=8)
        current_row += 1
        
        # Selected password display
        ttk.Label(self.gen_frame, text="Selected Password:", font=("Arial", 9, "bold")).grid(
            row=current_row, column=0, columnspan=2, sticky="w", padx=10, pady=(5, 2))
        current_row += 1
        
        result_frame = ttk.Frame(self.gen_frame)
        result_frame.grid(row=current_row, column=0, columnspan=2, pady=5, padx=10)
        
        self.password_var = tk.StringVar()
        ttk.Entry(result_frame, textvariable=self.password_var, state="readonly", width=40, font=("Courier", 10)).pack(side="left", padx=5)
        ttk.Button(result_frame, text="Copy", command=self.copy_password, width=10).pack(side="left", padx=2)
        ttk.Button(result_frame, text="💾 Full Export", command=self.export_password, width=12).pack(side="left", padx=2)
        ttk.Button(result_frame, text="📄 Pwd Only", command=self.export_password_only, width=12).pack(side="left", padx=2)
        current_row += 1
        
        # Password strength indicator
        self.strength_var = tk.StringVar()
        self.strength_label = ttk.Label(self.gen_frame, textvariable=self.strength_var, font=("Arial", 9), justify="left")
        self.strength_label.grid(row=current_row, column=0, columnspan=2, pady=8)
        current_row += 1
        
        # Password options label and export all button
        options_header_frame = ttk.Frame(self.gen_frame)
        options_header_frame.grid(row=current_row, column=0, columnspan=2, sticky="ew", padx=10, pady=(10, 2))
        ttk.Label(options_header_frame, text="Password Options:", font=("Arial", 9, "bold")).pack(side="left")
        self.export_all_pwd_only_btn = ttk.Button(options_header_frame, text="📝 Pwd Only", command=self.export_all_passwords_only, width=12)
        self.export_all_pwd_only_btn.pack(side="right", padx=2)
        self.export_all_pwd_only_btn.pack_forget()  # Hide initially
        self.export_all_btn = ttk.Button(options_header_frame, text="📦 Full Export", command=self.export_all_passwords, width=13)
        self.export_all_btn.pack(side="right")
        self.export_all_btn.pack_forget()  # Hide initially
        current_row += 1
        
        # Scrollable frame for password options
        self._create_password_options_display(current_row)
        
        # Initialize visibility
        self._toggle_generator_mode()
    
    def _build_random_generator(self, parent: ttk.Frame) -> None:
        """Build random password generator options."""
        row = 0
        # Length
        ttk.Label(parent, text="Length:").grid(row=row, column=0, sticky="w", padx=10, pady=5)
        self.length_var = tk.StringVar(value=str(DEFAULT_PASSWORD_LENGTH))
        ttk.Entry(parent, textvariable=self.length_var, width=8).grid(row=row, column=1, sticky="w", pady=5)
        row += 1

        # Checkboxes
        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digit_var = tk.BooleanVar(value=True)
        self.symbol_var = tk.BooleanVar(value=True)

        ttk.Checkbutton(parent, text="Uppercase (A-Z)", variable=self.upper_var).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
        row += 1
        ttk.Checkbutton(parent, text="Lowercase (a-z)", variable=self.lower_var).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
        row += 1
        ttk.Checkbutton(parent, text="Digits (0-9)", variable=self.digit_var).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
        row += 1
        ttk.Checkbutton(parent, text="Symbols (!@#$…)", variable=self.symbol_var).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
    
    def _build_personalized_generator(self, parent: ttk.Frame) -> None:
        """Build personalized password generator options."""
        row = 0
        # Input fields
        ttk.Label(parent, text="Name/Nickname:").grid(row=row, column=0, sticky="w", padx=10, pady=3)
        self.personal_name = tk.StringVar()
        ttk.Entry(parent, textvariable=self.personal_name, width=20).grid(
            row=row, column=1, sticky="w", pady=3)
        row += 1
        
        ttk.Label(parent, text="Year/Number:").grid(row=row, column=0, sticky="w", padx=10, pady=3)
        self.personal_year = tk.StringVar()
        ttk.Entry(parent, textvariable=self.personal_year, width=20).grid(
            row=row, column=1, sticky="w", pady=3)
        row += 1
        
        ttk.Label(parent, text="Favorite Word:").grid(row=row, column=0, sticky="w", padx=10, pady=3)
        self.personal_favorite = tk.StringVar()
        ttk.Entry(parent, textvariable=self.personal_favorite, width=20).grid(
            row=row, column=1, sticky="w", pady=3)
        row += 1
        
        # Options
        ttk.Label(parent, text="Transformations:", font=("Arial", 9, "bold")).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=10, pady=(8, 2))
        row += 1
        
        self.shuffle_order = tk.BooleanVar(value=True)
        self.apply_substitutions = tk.BooleanVar(value=True)
        self.allow_reversals = tk.BooleanVar(value=True)
        self.add_symbols = tk.BooleanVar(value=True)
        
        ttk.Checkbutton(parent, text="Shuffle component order", variable=self.shuffle_order).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
        row += 1
        ttk.Checkbutton(parent, text="Apply character substitutions (a→@, e→3)", 
                       variable=self.apply_substitutions).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
        row += 1
        ttk.Checkbutton(parent, text="Allow component reversals", variable=self.allow_reversals).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
        row += 1
        ttk.Checkbutton(parent, text="Add random symbols", variable=self.add_symbols).grid(
            row=row, column=0, columnspan=2, sticky="w", padx=30)
    
    def _toggle_generator_mode(self) -> None:
        """Toggle between random and personalized generator modes."""
        if self.gen_mode.get() == "random":
            self.random_frame.grid()
            self.personalized_frame.grid_remove()
        else:
            self.random_frame.grid_remove()
            self.personalized_frame.grid()
    
    def _create_password_options_display(self, row: int) -> None:
        """Create scrollable display for multiple password options."""
        # Create a canvas with scrollbar
        canvas_frame = ttk.Frame(self.gen_frame)
        canvas_frame.grid(row=row, column=0, columnspan=2, sticky="nsew", padx=10, pady=5)
        
        # Configure grid weight for expansion
        self.gen_frame.rowconfigure(row, weight=1)
        
        # Create canvas and scrollbar
        self.options_canvas = tk.Canvas(canvas_frame, height=200, bg="white", highlightthickness=1)
        scrollbar = ttk.Scrollbar(canvas_frame, orient="vertical", command=self.options_canvas.yview)
        
        # Create frame inside canvas
        self.options_inner_frame = ttk.Frame(self.options_canvas)
        self.options_canvas_window = self.options_canvas.create_window((0, 0), window=self.options_inner_frame, anchor="nw")
        
        # Configure canvas
        self.options_canvas.configure(yscrollcommand=scrollbar.set)
        
        # Pack canvas and scrollbar
        self.options_canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        
        # Bind configuration
        self.options_inner_frame.bind("<Configure>", lambda e: self.options_canvas.configure(scrollregion=self.options_canvas.bbox("all")))
        self.options_canvas.bind("<Configure>", self._on_canvas_configure)
        
        # Bind mouse wheel scrolling
        self.options_canvas.bind("<Enter>", self._bind_mousewheel)
        self.options_canvas.bind("<Leave>", self._unbind_mousewheel)
        
        # Initial message
        ttk.Label(self.options_inner_frame, text="Click a 'Generate' button to see password options", 
                 foreground="gray").pack(pady=20)
    
    def _on_canvas_configure(self, event):
        """Update canvas window width when canvas is resized."""
        self.options_canvas.itemconfig(self.options_canvas_window, width=event.width)
    
    def _bind_mousewheel(self, event):
        """Bind mouse wheel to canvas when mouse enters."""
        # Windows and MacOS
        self.options_canvas.bind_all("<MouseWheel>", self._on_mousewheel)
        # Linux
        self.options_canvas.bind_all("<Button-4>", self._on_mousewheel)
        self.options_canvas.bind_all("<Button-5>", self._on_mousewheel)
    
    def _unbind_mousewheel(self, event):
        """Unbind mouse wheel when mouse leaves canvas."""
        self.options_canvas.unbind_all("<MouseWheel>")
        self.options_canvas.unbind_all("<Button-4>")
        self.options_canvas.unbind_all("<Button-5>")
    
    def _on_mousewheel(self, event):
        """Handle mouse wheel scrolling."""
        # Windows and MacOS
        if event.num == 4 or event.delta > 0:
            self.options_canvas.yview_scroll(-1, "units")
        elif event.num == 5 or event.delta < 0:
            self.options_canvas.yview_scroll(1, "units")

    def generate_custom(self) -> None:
        """Generate custom number of passwords based on user input."""
        try:
            count = int(self.gen_count_var.get())
            if count < 1:
                messagebox.showerror("Invalid Input", "Please enter a number greater than 0.")
                return
            if count > 100:
                response = messagebox.askyesno(
                    "Large Number",
                    f"Generating {count} passwords may take time and use significant resources.\nContinue?"
                )
                if not response:
                    return
            
            self.generate_multiple(count)
        except ValueError:
            messagebox.showerror("Invalid Input", "Please enter a valid number.")

    def generate_multiple(self, count: int) -> None:
        """Generate multiple password variations for comparison.
        
        Args:
            count: Number of passwords to generate
        """
        # Clear previous options
        for widget in self.options_inner_frame.winfo_children():
            widget.destroy()
        
        # Show generating message for large counts
        if count > 10:
            loading_label = ttk.Label(self.options_inner_frame, 
                                     text=f"Generating {count} passwords...", 
                                     foreground="blue")
            loading_label.pack(pady=20)
            self.root.update_idletasks()
        
        # Generate passwords
        passwords = []
        for i in range(count):
            if self.gen_mode.get() == "random":
                pwd_data = self._generate_random_password_silent()
            else:
                pwd_data = self._generate_personalized_password_silent()
            
            if pwd_data:
                passwords.append(pwd_data)
        
        # Clear loading message
        for widget in self.options_inner_frame.winfo_children():
            widget.destroy()
        
        # Display passwords
        if passwords:
            # Store passwords for bulk export
            self.generated_passwords = passwords
            self._display_password_options(passwords)
            # Auto-select first password
            self._select_password(passwords[0])
            # Show export all button if multiple passwords
            if len(passwords) > 1:
                self.export_all_btn.pack(side="right")
                self.export_all_pwd_only_btn.pack(side="right", padx=2)
            else:
                self.export_all_btn.pack_forget()
                self.export_all_pwd_only_btn.pack_forget()
        else:
            self.generated_passwords = []
            self.export_all_btn.pack_forget()
            self.export_all_pwd_only_btn.pack_forget()
            ttk.Label(self.options_inner_frame, text="No passwords generated. Check your settings.", 
                     foreground="red").pack(pady=20)

    def generate(self) -> None:
        """Generate a secure password based on selected mode."""
        if self.gen_mode.get() == "random":
            self._generate_random_password()
        else:
            self._generate_personalized_password()
    
    def _display_password_options(self, passwords: list) -> None:
        """Display generated passwords in a list with select/copy buttons.
        
        Args:
            passwords: List of password data dictionaries
        """
        for idx, pwd_data in enumerate(passwords, 1):
            # Create frame for each password option
            option_frame = ttk.Frame(self.options_inner_frame, relief="solid", borderwidth=1)
            option_frame.pack(fill="x", padx=5, pady=3)
            
            # Password number and strength
            info_frame = ttk.Frame(option_frame)
            info_frame.pack(fill="x", padx=8, pady=5)
            
            ttk.Label(info_frame, text=f"#{idx}", font=("Arial", 9, "bold")).pack(side="left")
            
            # Strength indicator with color
            strength_text = f"{pwd_data['strength']['category']} ({pwd_data['strength']['entropy']:.1f} bits)"
            strength_color = pwd_data['strength']['color']
            ttk.Label(info_frame, text=strength_text, foreground=strength_color, 
                     font=("Arial", 8)).pack(side="left", padx=10)
            
            # Password display
            pwd_frame = ttk.Frame(option_frame)
            pwd_frame.pack(fill="x", padx=8, pady=5)
            
            pwd_entry = ttk.Entry(pwd_frame, font=("Courier", 10))
            pwd_entry.insert(0, pwd_data['password'])
            pwd_entry.config(state="readonly")
            pwd_entry.pack(side="left", fill="x", expand=True, padx=(0, 5))
            
            # Buttons
            ttk.Button(pwd_frame, text="Select", width=8,
                      command=lambda p=pwd_data: self._select_password(p)).pack(side="left", padx=2)
            ttk.Button(pwd_frame, text="Copy", width=8,
                      command=lambda pwd=pwd_data['password']: self._copy_to_clipboard(pwd)).pack(side="left", padx=2)
    
    def _select_password(self, pwd_data: dict) -> None:
        """Select a password and display it in the main result field.
        
        Args:
            pwd_data: Password data dictionary
        """
        self.password_var.set(pwd_data['password'])
        self._update_strength_display(pwd_data['strength'])
    
    def _copy_to_clipboard(self, password: str) -> None:
        """Copy a specific password to clipboard.
        
        Args:
            password: Password string to copy
        """
        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        messagebox.showinfo("Copied", "Password copied to clipboard!")
    
    def _generate_random_password_silent(self) -> Optional[dict]:
        """Generate random password without showing messagebox.
        
        Returns:
            Dictionary with password and strength info, or None if error
        """
        try:
            length = int(self.length_var.get())
            if length < 1 or length > MAX_PASSWORD_LENGTH:
                return None
        except ValueError:
            return None

        pool = ""
        if self.upper_var.get():   pool += string.ascii_uppercase
        if self.lower_var.get():   pool += string.ascii_lowercase
        if self.digit_var.get():   pool += string.digits
        if self.symbol_var.get():  pool += string.punctuation

        if not pool:
            return None

        password = ''.join(secrets.choice(pool) for _ in range(length))
        strength = self._calculate_password_strength(password, len(pool))
        
        return {
            'password': password,
            'strength': strength
        }
    
    def _generate_personalized_password_silent(self) -> Optional[dict]:
        """Generate personalized password without showing messagebox.
        
        Returns:
            Dictionary with password and strength info, or None if error
        """
        name = self.personal_name.get().strip()
        year = self.personal_year.get().strip()
        favorite = self.personal_favorite.get().strip()
        
        if not name and not year and not favorite:
            return None
        
        # Replace spaces with random special characters for better password security
        name = self._replace_spaces_with_specials(name)
        year = self._replace_spaces_with_specials(year)
        favorite = self._replace_spaces_with_specials(favorite)
        
        components = [comp for comp in [name, year, favorite] if comp]
        
        if self.shuffle_order.get():
            components = self._shuffle_components(components)
        
        if self.allow_reversals.get():
            components = self._apply_random_reversals(components)
        
        password = ''.join(components)
        
        if self.apply_substitutions.get():
            password = self._apply_character_substitutions(password)
        
        if self.add_symbols.get():
            password = self._add_random_symbols(password)
        
        password = self._randomize_case(password)
        
        pool_size = self._estimate_pool_size(password)
        strength = self._calculate_password_strength(password, pool_size)
        
        return {
            'password': password,
            'strength': strength
        }

    def _generate_random_password(self) -> None:
        """Generate a secure random password based on user preferences."""
        try:
            length = int(self.length_var.get())
            if length < 1:
                raise ValueError("Length must be at least 1")
            if length > MAX_PASSWORD_LENGTH:
                raise ValueError(f"Length must be at most {MAX_PASSWORD_LENGTH}")
        except ValueError as e:
            messagebox.showerror("Invalid Input", str(e) if str(e) else "Length must be a positive integer.")
            return

        pool = ""
        if self.upper_var.get():   pool += string.ascii_uppercase
        if self.lower_var.get():   pool += string.ascii_lowercase
        if self.digit_var.get():   pool += string.digits
        if self.symbol_var.get():  pool += string.punctuation

        if not pool:
            messagebox.showerror("Invalid Selection", "Select at least one character type.")
            return

        # Use secrets module for cryptographically secure random generation
        password = ''.join(secrets.choice(pool) for _ in range(length))
        self.password_var.set(password)
        
        # Calculate and display password strength
        strength = self._calculate_password_strength(password, len(pool))
        self._update_strength_display(strength)
        
        messagebox.showinfo("Generated", f"Password:\n{password}")
    
    def _generate_personalized_password(self) -> None:
        """Generate a personalized password from user information."""
        # Get input values
        name = self.personal_name.get().strip()
        year = self.personal_year.get().strip()
        favorite = self.personal_favorite.get().strip()
        
        # Validate inputs
        if not name and not year and not favorite:
            messagebox.showerror("Input Required", "Please enter at least one piece of information.")
            return
        
        # Replace spaces with random special characters for better password security
        name = self._replace_spaces_with_specials(name)
        year = self._replace_spaces_with_specials(year)
        favorite = self._replace_spaces_with_specials(favorite)
        
        # Collect non-empty components
        components = [comp for comp in [name, year, favorite] if comp]
        
        # Apply shuffling if enabled
        if self.shuffle_order.get():
            components = self._shuffle_components(components)
        
        # Apply reversals if enabled
        if self.allow_reversals.get():
            components = self._apply_random_reversals(components)
        
        # Combine components
        password = ''.join(components)
        
        # Apply character substitutions if enabled
        if self.apply_substitutions.get():
            password = self._apply_character_substitutions(password)
        
        # Add random symbols if enabled
        if self.add_symbols.get():
            password = self._add_random_symbols(password)
        
        # Randomize case
        password = self._randomize_case(password)
        
        # Set the password
        self.password_var.set(password)
        
        # Calculate and display password strength (estimate pool size)
        pool_size = self._estimate_pool_size(password)
        strength = self._calculate_password_strength(password, pool_size)
        self._update_strength_display(strength)
        
        messagebox.showinfo("Generated", f"Personalized Password:\n{password}")

    def _shuffle_components(self, components: list) -> list:
        """Randomly shuffle the order of password components.
        
        Args:
            components: List of password components
            
        Returns:
            Shuffled list of components
        """
        shuffled = []
        remaining = components.copy()
        
        while remaining:
            # Randomly pick one component
            idx = secrets.randbelow(len(remaining))
            shuffled.append(remaining.pop(idx))
        
        return shuffled
    
    def _replace_spaces_with_specials(self, text: str) -> str:
        """Replace spaces in text with random special characters.
        
        Spaces in passwords can cause issues and reduce security.
        This method replaces them with underscore, dash, or dot.
        
        Args:
            text: Input text that may contain spaces
            
        Returns:
            Text with spaces replaced by random special characters
        """
        if not text:
            return text
        
        # Special characters to use as replacements
        replacements = ['_', '-', '.']
        
        result = ""
        for char in text:
            if char == ' ':
                # Randomly choose a replacement character
                result += secrets.choice(replacements)
            else:
                result += char
        
        return result
    
    def _apply_random_reversals(self, components: list) -> list:
        """Randomly reverse some components.
        
        Args:
            components: List of password components
            
        Returns:
            List with some components possibly reversed
        """
        return [comp[::-1] if secrets.randbelow(2) else comp for comp in components]
    
    def _apply_character_substitutions(self, password: str) -> str:
        """Apply character substitutions using full l33t speak.
        
        Args:
            password: Original password string
            
        Returns:
            Password with character substitutions applied
        """
        result = ""
        for char in password:
            # 70% chance to substitute if character has a substitution
            if char in CHAR_SUBSTITUTIONS and secrets.randbelow(10) < 7:
                # Randomly choose from available substitution options
                options = CHAR_SUBSTITUTIONS[char]
                result += secrets.choice(options)
            else:
                result += char
        return result
    
    def _add_random_symbols(self, password: str) -> str:
        """Add random symbols at strategic positions.
        
        Args:
            password: Original password string
            
        Returns:
            Password with random symbols added
        """
        symbols = "!@#$%&*"
        # Add 1-3 random symbols at random positions
        num_symbols = secrets.randbelow(3) + 1
        
        password_list = list(password)
        for _ in range(num_symbols):
            symbol = secrets.choice(symbols)
            # Insert at random position
            pos = secrets.randbelow(len(password_list) + 1)
            password_list.insert(pos, symbol)
        
        return ''.join(password_list)
    
    def _randomize_case(self, password: str) -> str:
        """Randomly vary the case of alphabetic characters.
        
        Args:
            password: Original password string
            
        Returns:
            Password with randomized case
        """
        result = ""
        for char in password:
            if char.isalpha():
                # 50% chance to toggle case
                if secrets.randbelow(2):
                    result += char.swapcase()
                else:
                    result += char
            else:
                result += char
        return result
    
    def _estimate_pool_size(self, password: str) -> int:
        """Estimate the character pool size used in a password.
        
        Args:
            password: The password to analyze
            
        Returns:
            Estimated pool size
        """
        has_lower = any(c.islower() for c in password)
        has_upper = any(c.isupper() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_symbol = any(not c.isalnum() for c in password)
        
        pool_size = 0
        if has_lower: pool_size += 26
        if has_upper: pool_size += 26
        if has_digit: pool_size += 10
        if has_symbol: pool_size += 32  # Approximate number of common symbols
        
        return pool_size if pool_size > 0 else 1

    def copy_password(self) -> None:
        """Copy the generated password to clipboard."""
        password = self.password_var.get()
        if password:
            self.root.clipboard_clear()
            self.root.clipboard_append(password)
            messagebox.showinfo("Copied", "Password copied to clipboard!")
        else:
            messagebox.showwarning("No Password", "Generate a password first.")
    
    def export_password(self) -> None:
        """Export the current password to a TXT file."""
        password = self.password_var.get()
        if not password:
            messagebox.showwarning("No Password", "Generate a password first.")
            return
        
        # Open file dialog to choose save location
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export Password"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    # Write password information
                    f.write("=" * 60 + "\n")
                    f.write("Password Export\n")
                    f.write("=" * 60 + "\n\n")
                    
                    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Mode: {self.gen_mode.get().capitalize()}\n\n")
                    
                    f.write("PASSWORD:\n")
                    f.write("-" * 60 + "\n")
                    f.write(f"{password}\n")
                    f.write("-" * 60 + "\n\n")
                    
                    # Write strength information
                    strength_info = self.strength_var.get()
                    if strength_info:
                        # Extract just the first line (category and entropy)
                        first_line = strength_info.split('\n')[0]
                        f.write(f"Strength: {first_line}\n")
                    f.write(f"Length: {len(password)} characters\n\n")
                    
                    # Warning
                    f.write("SECURITY WARNING:\n")
                    f.write("-" * 60 + "\n")
                    f.write("Store this file in a secure location.\n")
                    f.write("Consider encrypting this file or deleting it after use.\n")
                    f.write("Do not share this file over unsecured channels.\n")
                    f.write("=" * 60 + "\n")
                
                messagebox.showinfo("Success", f"Password exported to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export password:\n{str(e)}")
    
    def export_password_only(self) -> None:
        """Export only the password without report."""
        password = self.password_var.get()
        if not password:
            messagebox.showwarning("No Password", "Generate a password first.")
            return
        
        # Open file dialog to choose save location
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export Password Only"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    # Write only the password
                    f.write(f"{password}\n")
                
                messagebox.showinfo("Success", f"Password exported to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export password:\n{str(e)}")
    
    def export_all_passwords(self) -> None:
        """Export all generated passwords to a TXT file."""
        if not self.generated_passwords:
            messagebox.showwarning("No Passwords", "Generate multiple passwords first.")
            return
        
        # Open file dialog to choose save location
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export All Passwords"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    # Write header
                    f.write("=" * 70 + "\n")
                    f.write("BULK PASSWORD EXPORT\n")
                    f.write("=" * 70 + "\n\n")
                    
                    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Mode: {self.gen_mode.get().capitalize()}\n")
                    f.write(f"Total Passwords: {len(self.generated_passwords)}\n\n")
                    
                    # Write each password
                    for idx, pwd_data in enumerate(self.generated_passwords, 1):
                        password = pwd_data['password']
                        strength = pwd_data['strength']
                        
                        f.write("=" * 70 + "\n")
                        f.write(f"PASSWORD #{idx}\n")
                        f.write("=" * 70 + "\n\n")
                        
                        f.write("PASSWORD:\n")
                        f.write("-" * 70 + "\n")
                        f.write(f"{password}\n")
                        f.write("-" * 70 + "\n\n")
                        
                        # Write strength information
                        f.write("STRENGTH:\n")
                        f.write("-" * 70 + "\n")
                        f.write(f"Category: {strength['category']}\n")
                        f.write(f"Entropy: {strength['entropy']:.1f} bits\n")
                        f.write(f"Pool Size: {strength['pool_size']}\n")
                        
                        # Add zxcvbn info if available
                        if strength.get('zxcvbn_used'):
                            f.write(f"Crack Time: {strength.get('crack_time', 'N/A')}\n")
                        
                        f.write(f"Length: {len(password)} characters\n")
                        f.write("-" * 70 + "\n\n")
                    
                    # Write security warning
                    f.write("=" * 70 + "\n")
                    f.write("SECURITY WARNING\n")
                    f.write("=" * 70 + "\n\n")
                    f.write("⚠ Store this file in a secure location.\n")
                    f.write("⚠ Consider encrypting this file or deleting it after use.\n")
                    f.write("⚠ Do not share this file over unsecured channels.\n")
                    f.write("⚠ Each password should be used for only one account.\n\n")
                    f.write("=" * 70 + "\n")
                
                messagebox.showinfo("Success", 
                    f"Exported {len(self.generated_passwords)} passwords to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export passwords:\n{str(e)}")
    
    def export_all_passwords_only(self) -> None:
        """Export all generated passwords without the report - just passwords."""
        if not self.generated_passwords:
            messagebox.showwarning("No Passwords", "Generate multiple passwords first.")
            return
        
        # Open file dialog to choose save location
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export All Passwords (Passwords Only)"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    # Write each password on a separate line
                    for pwd_data in self.generated_passwords:
                        password = pwd_data['password']
                        f.write(f"{password}\n")
                
                messagebox.showinfo("Success", 
                    f"Exported {len(self.generated_passwords)} passwords to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export passwords:\n{str(e)}")

    def _calculate_password_strength(self, password: str, pool_size: int) -> dict:
        """Calculate password strength metrics using zxcvbn if available.
        
        Args:
            password: The password to analyze
            pool_size: Size of the character pool used
            
        Returns:
            Dictionary with strength metrics
        """
        length = len(password)
        entropy = length * math.log2(pool_size) if pool_size > 0 else 0
        
        # Use zxcvbn if available for more accurate analysis
        if ZXCVBN_AVAILABLE and password:
            result = zxcvbn(password)
            score = result['score']  # 0-4
            
            # Map zxcvbn score to category
            score_map = {
                0: ("Very Weak", "red"),
                1: ("Weak", "orange"),
                2: ("Fair", "blue"),
                3: ("Strong", "purple"),
                4: ("Very Strong", "dark green")
            }
            category, color = score_map.get(score, ("Unknown", "gray"))
            
            # Get crack time estimate
            crack_time = result['crack_times_display']['offline_slow_hashing_1e4_per_second']
            
            # Get feedback
            feedback = result.get('feedback', {})
            warning = feedback.get('warning', '')
            suggestions = feedback.get('suggestions', [])
            
            return {
                "entropy": entropy,
                "category": category,
                "color": color,
                "pool_size": pool_size,
                "zxcvbn_score": score,
                "crack_time": crack_time,
                "warning": warning,
                "suggestions": suggestions,
                "zxcvbn_used": True
            }
        else:
            # Fallback to basic entropy calculation
            if entropy < 28:
                category = "Very Weak"
                color = "red"
            elif entropy < 36:
                category = "Weak"
                color = "orange"
            elif entropy < 60:
                category = "Fair"
                color = "blue"
            elif entropy < 128:
                category = "Strong"
                color = "purple"
            else:
                category = "Very Strong"
                color = "dark green"
                
            return {
                "entropy": entropy,
                "category": category,
                "color": color,
                "pool_size": pool_size,
                "zxcvbn_used": False
            }

    def _update_strength_display(self, strength: dict) -> None:
        """Update the password strength indicator.
        
        Args:
            strength: Dictionary with strength metrics
        """
        text = f"Strength: {strength['category']} (Entropy: {strength['entropy']:.1f} bits)"
        
        # Add zxcvbn information if available
        if strength.get('zxcvbn_used'):
            text += f"\nCrack time: {strength.get('crack_time', 'N/A')}"
            
            # Add warning if present
            if strength.get('warning'):
                text += f"\n⚠ {strength['warning']}"
            
            # Add suggestions if present
            suggestions = strength.get('suggestions', [])
            if suggestions:
                text += f"\n💡 " + "; ".join(suggestions[:2])  # Show max 2 suggestions
        
        self.strength_var.set(text)
        self.strength_label.config(foreground=strength['color'])

   
    # --------------------------- CRACKER TAB --------------------------- #
    
    def _build_cracker(self) -> None:
        """Build the password testing & cracking tab interface."""
        # Configure grid columns for centering
        self.crack_frame.columnconfigure(0, weight=0, minsize=200)
        self.crack_frame.columnconfigure(1, weight=1)
        
        current_row = 0
        
        # ============= PASSWORD STRENGTH ANALYSIS SECTION =============
        ttk.Label(self.crack_frame, text="Password Strength Analysis", 
                 font=("Arial", 11, "bold")).grid(row=current_row, column=0, columnspan=2, 
                                                  padx=10, pady=(10, 5))
        current_row += 1
        
        # Password input for analysis
        ttk.Label(self.crack_frame, text="Password to analyze:").grid(row=current_row, column=0, sticky="w", padx=10, pady=5)
        self.analyze_var = tk.StringVar()
        
        # Frame for analysis password entry and show/hide button
        analyze_frame = ttk.Frame(self.crack_frame)
        analyze_frame.grid(row=current_row, column=1, sticky="w", pady=5)
        
        self.analyze_entry = ttk.Entry(analyze_frame, textvariable=self.analyze_var, show="*", width=25)
        self.analyze_entry.pack(side="left", padx=(0, 5))
        
        # Show/hide button for analysis
        self.analyze_visible = tk.BooleanVar(value=False)
        self.analyze_show_btn = ttk.Button(
            analyze_frame, 
            text="👁", 
            command=self._toggle_analyze_visibility,
            width=3
        )
        self.analyze_show_btn.pack(side="left", padx=(0, 5))
        
        # Analyze button
        ttk.Button(analyze_frame, text="Analyze", command=self.analyze_password, width=10).pack(side="left")
        # Import button
        ttk.Button(analyze_frame, text="📁 Import File", command=self.import_passwords_for_analysis, width=12).pack(side="left", padx=5)
        current_row += 1
        
        # Analysis results display with frame
        analysis_display_frame = ttk.Frame(self.crack_frame, relief="sunken", borderwidth=1)
        analysis_display_frame.grid(row=current_row, column=0, columnspan=2, padx=20, pady=10, sticky="ew")
        
        self.analysis_result_var = tk.StringVar()
        self.analysis_label = ttk.Label(analysis_display_frame, textvariable=self.analysis_result_var, 
                                       font=("Courier", 9), wraplength=600, justify="left", padding=10)
        self.analysis_label.pack(fill="both", expand=True)
        current_row += 1
        
        # Improvement button frame (initially hidden)
        self.improve_btn_frame = ttk.Frame(self.crack_frame)
        self.improve_btn_frame.grid(row=current_row, column=0, columnspan=2, pady=5)
        
        ttk.Button(self.improve_btn_frame, text="💡 Help Me Improve This Password", 
                  command=self.improve_password, style="Accent.TButton").pack(side="left", padx=5)
        ttk.Button(self.improve_btn_frame, text="🔄 Generate Strong Password", 
                  command=self.generate_strong_password_from_analysis, style="Accent.TButton").pack(side="left", padx=5)
        
        # Hide the improvement buttons initially
        self.improve_btn_frame.grid_remove()
        current_row += 1
        
        # Separator
        ttk.Separator(self.crack_frame, orient="horizontal").grid(
            row=current_row, column=0, columnspan=2, sticky="ew", padx=10, pady=15)
        current_row += 1
        
        # ============= BRUTE FORCE TESTING SECTION =============
        ttk.Label(self.crack_frame, text="Brute-Force Testing", 
                 font=("Arial", 11, "bold")).grid(row=current_row, column=0, columnspan=2, 
                                                  padx=10, pady=(5, 5))
        current_row += 1
        
        # Target password (masked) with show/hide button
        ttk.Label(self.crack_frame, text="Target password:").grid(row=current_row, column=0, sticky="w", padx=10, pady=5)
        self.target_var = tk.StringVar()
        
        # Frame for password entry and show/hide button
        password_frame = ttk.Frame(self.crack_frame)
        password_frame.grid(row=current_row, column=1, sticky="w", pady=5)
        
        self.target_entry = ttk.Entry(password_frame, textvariable=self.target_var, show="*", width=25)
        self.target_entry.pack(side="left", padx=(0, 5))
        
        # Track password visibility state
        self.password_visible = tk.BooleanVar(value=False)
        self.show_hide_btn = ttk.Button(
            password_frame, 
            text="👁", 
            command=self._toggle_password_visibility,
            width=3
        )
        self.show_hide_btn.pack(side="left", padx=(0, 5))
        
        # Auto-detect button
        ttk.Button(
            password_frame, 
            text="🔍 Auto", 
            command=self._auto_detect_password_settings,
            width=8
        ).pack(side="left")
        current_row += 1

        # Max length to try
        ttk.Label(self.crack_frame, text="Max length to brute-force:").grid(row=current_row, column=0, sticky="w", padx=10, pady=5)
        self.max_length_var = tk.StringVar(value=str(DEFAULT_MAX_CRACK_LENGTH))
        ttk.Entry(self.crack_frame, textvariable=self.max_length_var, width=8).grid(row=current_row, column=1, sticky="w", pady=5)
        current_row += 1

        # Custom charset
        ttk.Label(self.crack_frame, text="Charset (e.g. abc123):").grid(row=current_row, column=0, sticky="w", padx=10, pady=5)
        self.charset_var = tk.StringVar(value=DEFAULT_CHARSET)
        charset_entry = ttk.Entry(self.crack_frame, textvariable=self.charset_var, width=45, font=("Courier", 9))
        charset_entry.grid(row=current_row, column=1, sticky="w", pady=5)
        current_row += 1

        # Buttons
        btn_frame = ttk.Frame(self.crack_frame)
        btn_frame.grid(row=current_row, column=0, columnspan=2, pady=12)
        ttk.Button(btn_frame, text="Start Brute-Force", command=self.start_crack).pack(side="left", padx=5)
        ttk.Button(btn_frame, text="Stop", command=self.stop_crack).pack(side="left", padx=5)
        current_row += 1

        # Progress / result
        self.result_var = tk.StringVar(value="Ready.")
        ttk.Label(self.crack_frame, textvariable=self.result_var, foreground="blue").grid(row=current_row, column=0, columnspan=2, pady=8)
        current_row += 1

        # Stats
        self.stats_var = tk.StringVar()
        ttk.Label(self.crack_frame, textvariable=self.stats_var).grid(row=current_row, column=0, columnspan=2, pady=4)
        current_row += 1

        # Disclaimer
        disclaimer = (
            "WARNING: This is a brute-force demo for educational purposes only.\n"
            "Real password cracking without permission is illegal."
        )
        ttk.Label(self.crack_frame, text=disclaimer, foreground="red", font=("Arial", 9, "italic"),
                  wraplength=500, justify="center").grid(row=current_row, column=0, columnspan=2, pady=15)

    def _toggle_password_visibility(self) -> None:
        """Toggle password visibility in the target password entry."""
        if self.password_visible.get():
            # Hide password
            self.target_entry.config(show="*")
            self.show_hide_btn.config(text="👁")
            self.password_visible.set(False)
        else:
            # Show password
            self.target_entry.config(show="")
            self.show_hide_btn.config(text="🙈")
            self.password_visible.set(True)
    
    def _toggle_analyze_visibility(self) -> None:
        """Toggle password visibility in the analysis password entry."""
        if self.analyze_visible.get():
            # Hide password
            self.analyze_entry.config(show="*")
            self.analyze_show_btn.config(text="👁")
            self.analyze_visible.set(False)
        else:
            # Show password
            self.analyze_entry.config(show="")
            self.analyze_show_btn.config(text="🙈")
            self.analyze_visible.set(True)
    
    def _auto_detect_password_settings(self) -> None:
        """Auto-detect password length and charset from target password."""
        target = self.target_var.get().strip()
        
        if not target:
            messagebox.showinfo("No Password", "Please enter a target password first.")
            return
        
        # Auto-detect length
        password_length = len(target)
        self.max_length_var.set(str(password_length))
        
        # Auto-detect charset - extract all unique characters from password
        charset_set = set(target)
        detected_charset = ''.join(sorted(charset_set))
        
        # Update charset
        self.charset_var.set(detected_charset)
        
        # Show info message with character analysis
        charset_info = []
        if any(c.islower() for c in target):
            charset_info.append("lowercase")
        if any(c.isupper() for c in target):
            charset_info.append("uppercase")
        if any(c.isdigit() for c in target):
            charset_info.append("digits")
        if any(not c.isalnum() for c in target):
            charset_info.append("symbols")
        
        info_text = f"✅ Auto-detected: Length={password_length}, Charset includes: {', '.join(charset_info)} ({len(detected_charset)} unique chars)"
        self.result_var.set(info_text)
    
    def analyze_password(self) -> None:
        """Analyze password strength using zxcvbn."""
        password = self.analyze_var.get()
        
        if not password:
            messagebox.showwarning("No Password", "Please enter a password to analyze.")
            return
        
        if not ZXCVBN_AVAILABLE:
            messagebox.showerror("zxcvbn Not Available", 
                               "zxcvbn library is not installed. Install it with: pip install zxcvbn")
            return
        
        # Analyze with zxcvbn with error handling
        try:
            result = zxcvbn(password)
        except Exception as e:
            messagebox.showerror("Analysis Error", f"Failed to analyze password: {str(e)}")
            return
        
        if not result or 'score' not in result:
            messagebox.showerror("Error", "Invalid result from zxcvbn analysis.")
            return
        
        score = result['score']  # 0-4
        
        # Map score to category and color
        score_map = {
            0: ("Very Weak", "red"),
            1: ("Weak", "orange"),
            2: ("Fair", "blue"),
            3: ("Strong", "purple"),
            4: ("Very Strong", "dark green")
        }
        category, color = score_map.get(score, ("Unknown", "gray"))
        
        # Build analysis text
        analysis_text = f"Strength: {category} (Score: {score}/4)\n"
        analysis_text += f"Length: {len(password)} characters\n"
        
        # Crack time estimates with error handling
        crack_times = result.get('crack_times_display', {})
        if not crack_times:
            analysis_text += f"\n⚠ Could not estimate crack times.\n"
        else:
            analysis_text += f"\n📊 Estimated Crack Times:\n"
            analysis_text += f"  • Online (10/sec): {crack_times.get('online_throttling_100_per_hour', 'N/A')}\n"
            analysis_text += f"  • Offline (10k/sec): {crack_times.get('offline_slow_hashing_1e4_per_second', 'N/A')}\n"
            analysis_text += f"  • Offline Fast (10B/sec): {crack_times.get('offline_fast_hashing_1e10_per_second', 'N/A')}\n"
        
        # Feedback
        feedback = result.get('feedback', {})
        warning = feedback.get('warning', '')
        suggestions = feedback.get('suggestions', [])
        
        if warning:
            analysis_text += f"\n⚠ Warning: {warning}\n"
        
        if suggestions:
            analysis_text += f"\n💡 Suggestions:\n"
            for i, suggestion in enumerate(suggestions, 1):
                analysis_text += f"  {i}. {suggestion}\n"
        
        # Pattern detection
        sequence = result.get('sequence', [])
        if sequence:
            analysis_text += f"\n🔍 Detected Patterns:\n"
            for pattern in sequence[:5]:  # Show first 5 patterns
                pattern_type = pattern.get('pattern', 'unknown')
                token = pattern.get('token', '')
                analysis_text += f"  • {pattern_type}: '{token}'\n"
        
        # Update display
        self.analysis_result_var.set(analysis_text)
        self.analysis_label.config(foreground=color)
        
        # Show improvement buttons if password is weak (score 0, 1, or 2)
        if score <= 2:
            self.improve_btn_frame.grid()
        else:
            self.improve_btn_frame.grid_remove()
    
    def improve_password(self) -> None:
        """Improve the analyzed password by applying suggestions."""
        password = self.analyze_var.get()
        
        if not password:
            messagebox.showinfo("No Password", "Please analyze a password first.")
            return
        
        # Apply improvements based on common patterns
        improved = password
        
        # 1. Increase length if too short (minimum 12 characters)
        if len(improved) < 12:
            # Add random characters
            additional_chars = 12 - len(improved)
            improved += ''.join(secrets.choice(string.ascii_letters + string.digits + string.punctuation) 
                              for _ in range(additional_chars))
        
        # 2. Add complexity - ensure it has all character types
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
            improved += secrets.choice(string.punctuation)
        
        # 3. Add some randomness by inserting characters at random positions
        improved_list = list(improved)
        for _ in range(2):  # Add 2 random characters
            pos = secrets.randbelow(len(improved_list) + 1)
            char = secrets.choice(string.ascii_letters + string.digits + string.punctuation)
            improved_list.insert(pos, char)
        
        improved = ''.join(improved_list)
        
        # Update the analysis field with improved password
        self.analyze_var.set(improved)
        
        # Show result message
        messagebox.showinfo(
            "Password Improved", 
            f"Original: {password}\n\nImproved: {improved}\n\n"
            f"Changes:\n• Increased length to {len(improved)} characters\n"
            f"• Added missing character types\n• Added randomness\n\n"
            f"Click 'Analyze' to check the new strength!"
        )
    
    def generate_strong_password_from_analysis(self) -> None:
        """Generate a completely new strong password."""
        # Generate a strong random password (16 characters with all types)
        length = 16
        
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
        
        new_password = ''.join(password_chars)
        
        # Update the analysis field
        self.analyze_var.set(new_password)
        
        # Auto-analyze the new password
        self.analyze_password()
        
        messagebox.showinfo(
            "Strong Password Generated", 
            f"New password: {new_password}\n\n"
            f"Length: {len(new_password)} characters\n"
            f"Contains: uppercase, lowercase, digits, and symbols\n\n"
            f"Password strength has been automatically analyzed!"
        )
    
    def import_passwords_for_analysis(self) -> None:
        """Import passwords from a file and analyze them."""
        # Open file dialog
        filename = filedialog.askopenfilename(
            filetypes=[
                ("Text files", "*.txt"),
                ("All files", "*.*")
            ],
            title="Import Passwords for Analysis"
        )
        
        if not filename:
            return
        
        if not ZXCVBN_AVAILABLE:
            messagebox.showerror("zxcvbn Not Available", 
                               "zxcvbn library is not installed. Install it with: pip install zxcvbn")
            return
        
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Extract passwords - try different formats
            passwords = []
            
            # Try to parse if it's an exported file (look for PASSWORD: markers)
            if "PASSWORD:" in content:
                lines = content.split('\n')
                for i, line in enumerate(lines):
                    if line.strip() == "PASSWORD:":
                        # Next non-empty line should be the password
                        for j in range(i + 1, len(lines)):
                            pwd = lines[j].strip()
                            if pwd and not pwd.startswith('-') and len(pwd) > 0:
                                passwords.append(pwd)
                                break
            else:
                # Simple format: one password per line
                passwords = [line.strip() for line in content.split('\n') 
                            if line.strip() and not line.startswith('#')]
            
            if not passwords:
                messagebox.showwarning("No Passwords Found", 
                                     "Could not find any passwords in the file.\n\n"
                                     "Expected format:\n"
                                     "- One password per line, or\n"
                                     "- Exported password file format")
                return
            
            # Ask user what to do
            if len(passwords) == 1:
                # Single password - just load it
                self.analyze_var.set(passwords[0])
                self.analyze_password()
            else:
                # Multiple passwords - show analysis window
                self._analyze_multiple_passwords(passwords, filename)
        
        except Exception as e:
            messagebox.showerror("Import Error", f"Failed to import file:\n{str(e)}")
    
    def _analyze_multiple_passwords(self, passwords: list, source_file: str) -> None:
        """Analyze multiple passwords and display results in a new window."""
        # Create analysis window
        analysis_window = tk.Toplevel(self.root)
        analysis_window.title(f"Batch Password Analysis - {len(passwords)} passwords")
        analysis_window.geometry("900x600")
        
        # Header
        header_frame = ttk.Frame(analysis_window)
        header_frame.pack(fill="x", padx=10, pady=10)
        
        ttk.Label(header_frame, text=f"Analyzing {len(passwords)} passwords from:", 
                 font=("Arial", 10, "bold")).pack(anchor="w")
        ttk.Label(header_frame, text=source_file, font=("Arial", 9)).pack(anchor="w")
        
        # Create treeview for results
        tree_frame = ttk.Frame(analysis_window)
        tree_frame.pack(fill="both", expand=True, padx=10, pady=5)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(tree_frame)
        scrollbar.pack(side="right", fill="y")
        
        # Treeview
        columns = ("#", "Password Preview", "Strength", "Score", "Length", "Crack Time")
        tree = ttk.Treeview(tree_frame, columns=columns, show="headings", 
                           yscrollcommand=scrollbar.set, height=20)
        scrollbar.config(command=tree.yview)
        
        # Configure columns
        tree.heading("#", text="#")
        tree.heading("Password Preview", text="Password Preview")
        tree.heading("Strength", text="Strength")
        tree.heading("Score", text="Score")
        tree.heading("Length", text="Length")
        tree.heading("Crack Time", text="Crack Time")
        
        tree.column("#", width=40)
        tree.column("Password Preview", width=150)
        tree.column("Strength", width=100)
        tree.column("Score", width=60)
        tree.column("Length", width=60)
        tree.column("Crack Time", width=150)
        
        tree.pack(fill="both", expand=True)
        
        # Analyze each password and add to tree
        score_map = {
            0: ("Very Weak", "red"),
            1: ("Weak", "orange"),
            2: ("Fair", "blue"),
            3: ("Strong", "purple"),
            4: ("Very Strong", "dark green")
        }
        
        weak_count = 0
        self.analysis_results = []
        
        for idx, password in enumerate(passwords, 1):
            try:
                result = zxcvbn(password)
                score = result.get('score', 0)
                category, color = score_map.get(score, ("Unknown", "gray"))
                crack_time = result.get('crack_times_display', {}).get(
                    'offline_slow_hashing_1e4_per_second', 'N/A')
                
                # Store full analysis
                self.analysis_results.append({
                    'password': password,
                    'score': score,
                    'result': result,
                    'index': idx,
                    'category': category
                })
                
                # Create preview (first 4 and last 3 chars)
                if len(password) > 10:
                    preview = password[:4] + "..." + password[-3:]
                else:
                    preview = password[:4] + "***"
                
                # Insert into tree
                item = tree.insert("", "end", values=(
                    idx,
                    preview,
                    category,
                    f"{score}/4",
                    len(password),
                    crack_time
                ))
                
                # Color code by strength
                if score <= 2:
                    weak_count += 1
                    tree.item(item, tags=('weak',))
                
            except Exception as e:
                tree.insert("", "end", values=(
                    idx,
                    "***",
                    "Error",
                    "-",
                    len(password),
                    f"Analysis failed"
                ))
        
        # Configure tags for colors
        tree.tag_configure('weak', foreground='red')
        
        # Summary frame
        summary_frame = ttk.Frame(analysis_window)
        summary_frame.pack(fill="x", padx=10, pady=10)
        
        ttk.Label(summary_frame, text=f"Total: {len(passwords)} passwords", 
                 font=("Arial", 9, "bold")).pack(side="left", padx=10)
        ttk.Label(summary_frame, text=f"Weak (score ≤2): {weak_count}", 
                 foreground="red", font=("Arial", 9, "bold")).pack(side="left", padx=10)
        ttk.Label(summary_frame, text=f"Strong (score >2): {len(passwords) - weak_count}", 
                 foreground="dark green", font=("Arial", 9, "bold")).pack(side="left", padx=10)
        
        # Buttons
        btn_frame = ttk.Frame(analysis_window)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="📄 Pwd Only", 
                  command=lambda: self._export_passwords_only_from_analysis(passwords)).pack(side="left", padx=5)
        
        ttk.Button(btn_frame, text="📊 Full Report", 
                  command=lambda: self._export_analysis_report(passwords, tree)).pack(side="left", padx=5)
        
        # Improve Weak Passwords button (only show if there are weak ones)
        if weak_count > 0:
            ttk.Button(btn_frame, text="🔧 Improve Weak", 
                      command=lambda: self._improve_weak_passwords_batch()).pack(side="left", padx=5)
        
        ttk.Button(btn_frame, text="Close", 
                  command=analysis_window.destroy).pack(side="left", padx=5)
        
        # Ask if user wants to auto-export report
        if messagebox.askyesno("Export Report?", 
                              f"Analysis complete!\n\n"
                              f"Total: {len(passwords)} passwords\n"
                              f"Weak: {weak_count}\n"
                              f"Strong: {len(passwords) - weak_count}\n\n"
                              f"Export analysis report now?"):
            self._export_analysis_report(passwords, tree)
    
    def _export_passwords_only_from_analysis(self, passwords: list) -> None:
        """Export only the passwords from analysis without report."""
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export Passwords Only"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    # Write only passwords, one per line
                    for password in passwords:
                        f.write(f"{password}\n")
                
                messagebox.showinfo("Success", f"Exported {len(passwords)} passwords to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export passwords:\n{str(e)}")
    
    def _export_analysis_report(self, passwords: list, tree: ttk.Treeview) -> None:
        """Export the detailed analysis report to a file."""
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export Analysis Report"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write("=" * 70 + "\n")
                    f.write("PASSWORD STRENGTH ANALYSIS REPORT\n")
                    f.write("=" * 70 + "\n\n")
                    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Total Passwords Analyzed: {len(self.analysis_results)}\n\n")
                    
                    # Summary statistics
                    weak_count = sum(1 for item in self.analysis_results if item['score'] <= 2)
                    f.write("SUMMARY:\n")
                    f.write("-" * 70 + "\n")
                    f.write(f"Weak Passwords (score ≤2): {weak_count}\n")
                    f.write(f"Strong Passwords (score >2): {len(self.analysis_results) - weak_count}\n\n")
                    
                    # Detailed analysis for each password
                    for item in self.analysis_results:
                        password = item['password']
                        score = item['score']
                        result = item['result']
                        category = item['category']
                        
                        f.write("=" * 70 + "\n")
                        f.write(f"PASSWORD #{item['index']}\n")
                        f.write("=" * 70 + "\n\n")
                        
                        # Password itself
                        f.write("PASSWORD:\n")
                        f.write("-" * 70 + "\n")
                        f.write(f"{password}\n")
                        f.write("-" * 70 + "\n\n")
                        
                        # Strength analysis
                        f.write("STRENGTH ANALYSIS:\n")
                        f.write("-" * 70 + "\n")
                        f.write(f"Category: {category}\n")
                        f.write(f"Score: {score}/4\n")
                        f.write(f"Length: {len(password)} characters\n")
                        
                        # Character composition
                        has_lower = any(c.islower() for c in password)
                        has_upper = any(c.isupper() for c in password)
                        has_digit = any(c.isdigit() for c in password)
                        has_symbol = any(not c.isalnum() for c in password)
                        
                        f.write(f"Lowercase: {'Yes' if has_lower else 'No'}\n")
                        f.write(f"Uppercase: {'Yes' if has_upper else 'No'}\n")
                        f.write(f"Digits: {'Yes' if has_digit else 'No'}\n")
                        f.write(f"Symbols: {'Yes' if has_symbol else 'No'}\n")
                        f.write("-" * 70 + "\n\n")
                        
                        # Crack times
                        crack_times = result.get('crack_times_display', {})
                        if crack_times:
                            f.write("ESTIMATED CRACK TIMES:\n")
                            f.write("-" * 70 + "\n")
                            f.write(f"  • Online (throttled): {crack_times.get('online_throttling_100_per_hour', 'N/A')}\n")
                            f.write(f"  • Online (unthrottled): {crack_times.get('online_no_throttling_10_per_second', 'N/A')}\n")
                            f.write(f"  • Offline (slow hash): {crack_times.get('offline_slow_hashing_1e4_per_second', 'N/A')}\n")
                            f.write(f"  • Offline (fast hash): {crack_times.get('offline_fast_hashing_1e10_per_second', 'N/A')}\n")
                            f.write("-" * 70 + "\n\n")
                        
                        # Feedback
                        feedback = result.get('feedback', {})
                        warning = feedback.get('warning', '')
                        suggestions = feedback.get('suggestions', [])
                        
                        if warning or suggestions:
                            f.write("FEEDBACK:\n")
                            f.write("-" * 70 + "\n")
                            if warning:
                                f.write(f"⚠ Warning: {warning}\n")
                            if suggestions:
                                f.write("💡 Suggestions:\n")
                                for i, suggestion in enumerate(suggestions, 1):
                                    f.write(f"  {i}. {suggestion}\n")
                            f.write("-" * 70 + "\n\n")
                        
                        # Pattern detection
                        sequence = result.get('sequence', [])
                        if sequence:
                            f.write("DETECTED PATTERNS:\n")
                            f.write("-" * 70 + "\n")
                            for pattern in sequence[:5]:
                                pattern_type = pattern.get('pattern', 'unknown')
                                token = pattern.get('token', '')
                                f.write(f"  • {pattern_type}: '{token}'\n")
                            f.write("-" * 70 + "\n\n")
                    
                    f.write("=" * 70 + "\n")
                    f.write("END OF REPORT\n")
                    f.write("=" * 70 + "\n")
                
                messagebox.showinfo("Success", f"Detailed analysis report exported to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export report:\n{str(e)}")
    
    def _improve_weak_passwords_batch(self) -> None:
        """Improve all weak passwords and show results."""
        if not hasattr(self, 'analysis_results'):
            messagebox.showerror("Error", "No analysis results found.")
            return
        
        # Filter weak passwords (score ≤ 2)
        weak_passwords = [item for item in self.analysis_results if item['score'] <= 2]
        
        if not weak_passwords:
            messagebox.showinfo("No Weak Passwords", "No weak passwords to improve!")
            return
        
        # Create improvement window
        improve_window = tk.Toplevel(self.root)
        improve_window.title(f"Improved Passwords - {len(weak_passwords)} passwords")
        improve_window.geometry("1000x600")
        
        # Header
        ttk.Label(improve_window, 
                 text=f"Improved {len(weak_passwords)} weak passwords", 
                 font=("Arial", 11, "bold")).pack(pady=10)
        
        # Create frame for comparison table
        tree_frame = ttk.Frame(improve_window)
        tree_frame.pack(fill="both", expand=True, padx=10, pady=5)
        
        scrollbar = ttk.Scrollbar(tree_frame)
        scrollbar.pack(side="right", fill="y")
        
        # Treeview with before/after
        columns = ("#", "Original", "Old Score", "Improved", "New Score", "Improvement")
        tree = ttk.Treeview(tree_frame, columns=columns, show="headings",
                           yscrollcommand=scrollbar.set, height=20)
        scrollbar.config(command=tree.yview)
        
        tree.heading("#", text="#")
        tree.heading("Original", text="Original Password")
        tree.heading("Old Score", text="Old Score")
        tree.heading("Improved", text="Improved Password")
        tree.heading("New Score", text="New Score")
        tree.heading("Improvement", text="Improvement")
        
        tree.column("#", width=40)
        tree.column("Original", width=180)
        tree.column("Old Score", width=80)
        tree.column("Improved", width=220)
        tree.column("New Score", width=80)
        tree.column("Improvement", width=100)
        
        tree.pack(fill="both", expand=True)
        
        # Store improved passwords for export
        improved_passwords_data = []
        
        # Improve each weak password
        for item in weak_passwords:
            original = item['password']
            old_score = item['score']
            
            # Apply improvement logic
            improved = self._apply_password_improvements(original)
            
            # Analyze improved password
            try:
                new_result = zxcvbn(improved)
                new_score = new_result.get('score', 0)
                
                # Calculate improvement
                score_diff = new_score - old_score
                if score_diff > 0:
                    improvement = f"+{score_diff} 📈"
                else:
                    improvement = "No change"
                
                # Add to tree
                tree.insert("", "end", values=(
                    item['index'],
                    original[:20] + "..." if len(original) > 20 else original,
                    f"{old_score}/4",
                    improved[:25] + "..." if len(improved) > 25 else improved,
                    f"{new_score}/4",
                    improvement
                ))
                
                # Store for export
                improved_passwords_data.append({
                    'original': original,
                    'improved': improved,
                    'old_score': old_score,
                    'new_score': new_score,
                    'old_result': item['result'],
                    'new_result': new_result
                })
            except Exception as e:
                tree.insert("", "end", values=(
                    item['index'],
                    original[:20] + "...",
                    f"{old_score}/4",
                    "Error",
                    "-",
                    "Failed"
                ))
        
        # Buttons
        btn_frame = ttk.Frame(improve_window)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="📄 Pwd Only",
                  command=lambda: self._export_improved_passwords_only(improved_passwords_data)).pack(side="left", padx=5)
        
        ttk.Button(btn_frame, text="💾 Full Export",
                  command=lambda: self._export_improved_passwords(improved_passwords_data)).pack(side="left", padx=5)
        
        ttk.Button(btn_frame, text="📊 Comparison Report",
                  command=lambda: self._export_comparison_report(improved_passwords_data)).pack(side="left", padx=5)
        
        ttk.Button(btn_frame, text="Close",
                  command=improve_window.destroy).pack(side="left", padx=5)
    
    def _apply_password_improvements(self, password: str) -> str:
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
        
        # 3. Insert random characters at random positions for added entropy
        improved_list = list(improved)
        for _ in range(2):  # Add 2 random characters
            pos = secrets.randbelow(len(improved_list) + 1)
            char = secrets.choice(string.ascii_letters + string.digits + string.punctuation)
            improved_list.insert(pos, char)
        
        return ''.join(improved_list)
    
    def _export_improved_passwords_only(self, improved_data: list) -> None:
        """Export only improved passwords without any report."""
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export Improved Passwords (Passwords Only)"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    # Write only the improved passwords, one per line
                    for item in improved_data:
                        f.write(f"{item['improved']}\n")
                
                messagebox.showinfo("Success", 
                                  f"Exported {len(improved_data)} improved passwords to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export:\n{str(e)}")
    
    def _export_improved_passwords(self, improved_data: list) -> None:
        """Export improved passwords to a file."""
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export Improved Passwords"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write("=" * 70 + "\n")
                    f.write("IMPROVED PASSWORDS EXPORT\n")
                    f.write("=" * 70 + "\n\n")
                    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Total Improved: {len(improved_data)}\n\n")
                    
                    for idx, item in enumerate(improved_data, 1):
                        f.write("=" * 70 + "\n")
                        f.write(f"PASSWORD #{idx}\n")
                        f.write("=" * 70 + "\n\n")
                        
                        f.write("IMPROVED PASSWORD:\n")
                        f.write("-" * 70 + "\n")
                        f.write(f"{item['improved']}\n")
                        f.write("-" * 70 + "\n\n")
                        
                        f.write("COMPARISON:\n")
                        f.write("-" * 70 + "\n")
                        f.write(f"Original: {item['original']}\n")
                        f.write(f"Original Score: {item['old_score']}/4\n")
                        f.write(f"New Score: {item['new_score']}/4\n")
                        f.write(f"Improvement: +{item['new_score'] - item['old_score']} points\n")
                        f.write("-" * 70 + "\n\n")
                    
                    f.write("=" * 70 + "\n")
                    f.write("SECURITY NOTES\n")
                    f.write("=" * 70 + "\n")
                    f.write("• Store this file securely\n")
                    f.write("• Consider encrypting this file\n")
                    f.write("• Update your passwords in the respective accounts\n")
                    f.write("=" * 70 + "\n")
                
                messagebox.showinfo("Success", 
                                  f"Exported {len(improved_data)} improved passwords to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export:\n{str(e)}")
    
    def _export_comparison_report(self, improved_data: list) -> None:
        """Export detailed comparison report."""
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Export Comparison Report"
        )
        
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write("=" * 70 + "\n")
                    f.write("PASSWORD IMPROVEMENT COMPARISON REPORT\n")
                    f.write("=" * 70 + "\n\n")
                    f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Passwords Improved: {len(improved_data)}\n\n")
                    
                    for idx, item in enumerate(improved_data, 1):
                        f.write(f"\n{'=' * 70}\n")
                        f.write(f"PASSWORD #{idx}\n")
                        f.write(f"{'=' * 70}\n\n")
                        
                        # Original
                        f.write("ORIGINAL PASSWORD:\n")
                        f.write(f"  Password: {item['original']}\n")
                        f.write(f"  Score: {item['old_score']}/4\n")
                        f.write(f"  Length: {len(item['original'])}\n")
                        old_crack = item['old_result'].get('crack_times_display', {}).get(
                            'offline_slow_hashing_1e4_per_second', 'N/A')
                        f.write(f"  Crack Time: {old_crack}\n\n")
                        
                        # Improved
                        f.write("IMPROVED PASSWORD:\n")
                        f.write(f"  Password: {item['improved']}\n")
                        f.write(f"  Score: {item['new_score']}/4\n")
                        f.write(f"  Length: {len(item['improved'])}\n")
                        new_crack = item['new_result'].get('crack_times_display', {}).get(
                            'offline_slow_hashing_1e4_per_second', 'N/A')
                        f.write(f"  Crack Time: {new_crack}\n\n")
                        
                        # Improvement
                        f.write("IMPROVEMENT:\n")
                        f.write(f"  Score Change: +{item['new_score'] - item['old_score']} points\n")
                        f.write(f"  Length Change: +{len(item['improved']) - len(item['original'])} chars\n")
                    
                    f.write(f"\n{'=' * 70}\n")
                
                messagebox.showinfo("Success", f"Comparison report exported to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to export report:\n{str(e)}")
    
    # ----------------------- BRUTE-FORCE LOGIC ------------------------ #
   
    def start_crack(self) -> None:
        """Start the brute-force cracking process."""
        target = self.target_var.get().strip()
        if not target:
            messagebox.showerror("Error", "Enter a target password.")
            return

        try:
            max_len = int(self.max_length_var.get())
            if max_len < 1:
                raise ValueError("Max length must be at least 1")
            if max_len > 10:
                response = messagebox.askyesno(
                    "Warning",
                    f"Trying lengths up to {max_len} may take a very long time.\nContinue?"
                )
                if not response:
                    return
        except ValueError as e:
            messagebox.showerror("Error", str(e) if str(e) else "Max length must be a positive integer.")
            return

        charset = self.charset_var.get().strip()
        if not charset:
            messagebox.showerror("Error", "Provide a non-empty charset.")
            return
        
        # Remove duplicate characters from charset
        charset = ''.join(sorted(set(charset)))

        # Reset UI and stop event
        self.stop_event.clear()
        self.result_var.set("Running brute-force…")
        self.stats_var.set("")

        # Run in a background thread so GUI stays responsive
        Thread(target=self._bruteforce_worker, args=(target, max_len, charset), daemon=True).start()

    def stop_crack(self) -> None:
        """Stop the brute-force cracking process."""
        self.stop_event.set()
        self.result_var.set("Stopped by user.")

    def _bruteforce_worker(self, target: str, max_len: int, charset: str) -> None:
        """Worker thread for brute-force password cracking.
        
        Args:
            target: The target password to crack
            max_len: Maximum password length to try
            charset: Character set to use for generation
        """
        start = time.time()
        attempts = 0
        found = False

        try:
            for length in range(1, max_len + 1):
                if self.stop_event.is_set():
                    return

                # itertools.product generates every combination of the given length
                for combo in itertools.product(charset, repeat=length):
                    if self.stop_event.is_set():
                        return

                    attempts += 1
                    guess = ''.join(combo)

                    # Update stats periodically (keeps GUI responsive)
                    if attempts % STATS_UPDATE_INTERVAL == 0:
                        elapsed = time.time() - start
                        rate = attempts / elapsed if elapsed > 0 else 0
                        stats_text = (
                            f"Len={length} | Attempts={attempts:,} | "
                            f"{rate:,.0f} tries/sec | Elapsed={elapsed:.1f}s"
                        )
                        # Use thread-safe GUI update
                        self._safe_gui_update(self.stats_var.set, stats_text)

                    if guess == target:
                        elapsed = time.time() - start
                        rate = attempts / elapsed if elapsed > 0 else 0
                        result_text = f"FOUND: {guess}"
                        stats_text = f"Cracked in {attempts:,} attempts ({elapsed:.2f}s, {rate:,.0f} tries/sec)"
                        
                        # Thread-safe GUI updates with proper closure handling
                        self._safe_gui_update(self.result_var.set, result_text)
                        self._safe_gui_update(self.stats_var.set, stats_text)
                        
                        # Fix lambda closure issue by capturing values in default arguments
                        def show_success_dialog(guessed_pwd=guess, elapsed_time=elapsed):
                            messagebox.showinfo(
                                "Success", 
                                f"Password cracked!\n{guessed_pwd}\nTime: {elapsed_time:.2f}s"
                            )
                        self._safe_gui_update(show_success_dialog)
                        found = True
                        return

        finally:
            if not found and not self.stop_event.is_set():
                elapsed = time.time() - start
                self._safe_gui_update(self.result_var.set, "NOT FOUND within limits.")
                self._safe_gui_update(self.stats_var.set, f"Exhausted search space in {elapsed:.2f}s")



if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordApp(root)
    root.mainloop()