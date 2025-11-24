"""
Brute-force password cracking demonstration logic.
"""
import time
import itertools
from threading import Event
from typing import Callable, Optional
from config import STATS_UPDATE_INTERVAL


def bruteforce_password(target: str, max_len: int, charset: str, 
                        stop_event: Event,
                        update_callback: Optional[Callable] = None,
                        success_callback: Optional[Callable] = None) -> None:
    """Worker function for brute-force password cracking.
    
    Args:
        target: The target password to crack
        max_len: Maximum password length to try
        charset: Character set to use for generation
        stop_event: Event to signal stopping
        update_callback: Callback for progress updates (attempts, rate, elapsed, length)
        success_callback: Callback when password is found (password, attempts, elapsed, rate)
    """
    start = time.time()
    attempts = 0
    found = False
    
    try:
        for length in range(1, max_len + 1):
            if stop_event.is_set():
                return
            
            # Generate every combination of the given length
            for combo in itertools.product(charset, repeat=length):
                if stop_event.is_set():
                    return
                
                attempts += 1
                guess = ''.join(combo)
                
                # Update stats periodically
                if attempts % STATS_UPDATE_INTERVAL == 0 and update_callback:
                    elapsed = time.time() - start
                    rate = attempts / elapsed if elapsed > 0 else 0
                    update_callback(attempts, rate, elapsed, length)
                
                if guess == target:
                    elapsed = time.time() - start
                    rate = attempts / elapsed if elapsed > 0 else 0
                    if success_callback:
                        success_callback(guess, attempts, elapsed, rate)
                    found = True
                    return
    
    finally:
        if not found and not stop_event.is_set():
            elapsed = time.time() - start
            # Optionally signal completion without success
            pass


def estimate_brute_force_time(password_length: int, charset_size: int, 
                              guesses_per_second: float = 1e9) -> float:
    """Estimate time to brute-force a password.
    
    Args:
        password_length: Length of the password
        charset_size: Size of the character set
        guesses_per_second: Number of guesses per second
        
    Returns:
        Estimated time in seconds
    """
    total_combinations = charset_size ** password_length
    return total_combinations / (2 * guesses_per_second)  # Average case


def format_time(seconds: float) -> str:
    """Format seconds into human-readable time string.
    
    Args:
        seconds: Time in seconds
        
    Returns:
        Formatted time string
    """
    if seconds < 1:
        return "less than a second"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        minutes = seconds / 60
        return f"{minutes:.1f} minutes"
    elif seconds < 86400:
        hours = seconds / 3600
        return f"{hours:.1f} hours"
    elif seconds < 31536000:
        days = seconds / 86400
        return f"{days:.1f} days"
    else:
        years = seconds / 31536000
        return f"{years:.1f} years"

