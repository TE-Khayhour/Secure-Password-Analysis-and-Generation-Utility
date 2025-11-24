"""
Password strength analysis and zxcvbn integration.
"""
import math
from typing import Dict
from config import ZXCVBN_AVAILABLE

if ZXCVBN_AVAILABLE:
    from zxcvbn import zxcvbn


def calculate_password_strength(password: str, pool_size: int) -> Dict:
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


def analyze_password_detailed(password: str) -> Dict:
    """Perform detailed password analysis using zxcvbn.
    
    Args:
        password: The password to analyze
        
    Returns:
        Dictionary with detailed analysis results
    """
    if not ZXCVBN_AVAILABLE:
        return {
            'error': 'zxcvbn not available',
            'message': 'Install zxcvbn with: pip install zxcvbn'
        }
    
    try:
        result = zxcvbn(password)
        
        if not result or 'score' not in result:
            return {'error': 'Invalid result from zxcvbn'}
        
        score = result['score']
        
        # Map score to category and color
        score_map = {
            0: ("Very Weak", "red"),
            1: ("Weak", "orange"),
            2: ("Fair", "blue"),
            3: ("Strong", "purple"),
            4: ("Very Strong", "dark green")
        }
        category, color = score_map.get(score, ("Unknown", "gray"))
        
        return {
            'success': True,
            'password': password,
            'score': score,
            'category': category,
            'color': color,
            'result': result
        }
    except Exception as e:
        return {
            'error': 'Analysis failed',
            'message': str(e)
        }

