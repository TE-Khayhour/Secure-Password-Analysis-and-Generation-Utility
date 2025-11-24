"""
Secure Password Analysis and Generation Utility - Main Entry Point
Run this file to start the application.
"""
import tkinter as tk
from gui_app import PasswordApp


if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordApp(root)
    root.mainloop()

