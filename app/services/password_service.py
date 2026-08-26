import math
import re
from typing import Dict, Any, List

COMMON_WEAK_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "12345", "1234", "111111",
    "admin", "welcome", "qwerty", "abc123", "password123", "letmein", "iloveyou",
    "monkey", "dragon", "master", "sunshine", "princess", "football", "shadow",
    "superman", "trustno1", "default", "root", "toor", "pass", "test", "guest",
    "administrator", "welcome1", "summer2023", "winter2023", "spring2024", "password1"
}

KEYBOARD_PATTERNS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "0987654321", "abcdefghijklmnopqrstuvwxyz"
]

def calculate_shannon_entropy(password: str) -> float:
    """Calculates Shannon entropy in bits per character."""
    if not password:
        return 0.0
    length = len(password)
    char_counts = {}
    for char in password:
        char_counts[char] = char_counts.get(char, 0) + 1
    
    entropy = 0.0
    for count in char_counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy * length, 2)

def calculate_keyspace_entropy(password: str) -> float:
    """Calculates keyspace entropy: L * log2(Pool Size)."""
    if not password:
        return 0.0
    
    pool_size = 0
    if re.search(r'[a-z]', password):
        pool_size += 26
    if re.search(r'[A-Z]', password):
        pool_size += 26
    if re.search(r'\d', password):
        pool_size += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        pool_size += 32
        
    if pool_size == 0:
        return 0.0
        
    return round(len(password) * math.log2(pool_size), 2)

def estimate_crack_time(entropy_bits: float) -> Dict[str, str]:
    """
    Estimates time to crack based on entropy bits under:
    - Online throttled attack: 100 attempts / sec
    - Offline GPU hashcat attack: 10,000,000,000 (10 GH/s) attempts / sec
    """
    combinations = 2 ** entropy_bits
    
    def format_duration(seconds: float) -> str:
        if seconds < 0.001:
            return "Instantaneous (< 1 millisecond)"
        elif seconds < 1:
            return f"{round(seconds * 1000)} milliseconds"
        elif seconds < 60:
            return f"{round(seconds, 1)} seconds"
        elif seconds < 3600:
            return f"{round(seconds / 60, 1)} minutes"
        elif seconds < 86400:
            return f"{round(seconds / 3600, 1)} hours"
        elif seconds < 31536000:
            return f"{round(seconds / 86400, 1)} days"
        elif seconds < 31536000 * 100:
            return f"{round(seconds / 31536000, 1)} years"
        elif seconds < 31536000 * 1000000:
            return f"{round(seconds / (31536000 * 1000), 1)} thousand years"
        elif seconds < 31536000 * 1000000000:
            return f"{round(seconds / (31536000 * 1000000), 1)} million years"
        else:
            return "Centuries (Billions of years)"

    online_sec = (combinations / 2) / 100
    offline_gpu_sec = (combinations / 2) / 1e10

    return {
        "online_throttled": format_duration(online_sec),
        "offline_fast_hashcat": format_duration(offline_gpu_sec)
    }

def audit_password(password: str) -> Dict[str, Any]:
    """
    Conducts a comprehensive zero-storage password strength and entropy audit.
    """
    if not password:
        return {
            "score": 0,
            "strength": "EMPTY",
            "entropy_bits": 0.0,
            "checks": [],
            "crack_time": estimate_crack_time(0.0),
            "recommendations": ["Password cannot be empty."]
        }
        
    length = len(password)
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digits = bool(re.search(r'\d', password))
    has_symbols = bool(re.search(r'[^a-zA-Z0-9]', password))
    
    checks = [
        {"name": "Length >= 12 characters", "passed": length >= 12, "detail": f"{length} chars (Recommended: 12-16+)"},
        {"name": "Uppercase letter (A-Z)", "passed": has_upper, "detail": "Contains uppercase" if has_upper else "Missing uppercase"},
        {"name": "Lowercase letter (a-z)", "passed": has_lower, "detail": "Contains lowercase" if has_lower else "Missing lowercase"},
        {"name": "Number (0-9)", "passed": has_digits, "detail": "Contains numeric digits" if has_digits else "Missing digits"},
        {"name": "Special symbol (!@#$...)", "passed": has_symbols, "detail": "Contains special characters" if has_symbols else "Missing symbols"}
    ]
    
    # Pattern and common word detection
    is_common = password.lower() in COMMON_WEAK_PASSWORDS
    has_repeated = bool(re.search(r'(.)\1{2,}', password))
    has_sequential = False
    for pat in KEYBOARD_PATTERNS:
        for i in range(len(pat) - 2):
            sub = pat[i:i+3]
            if sub in password.lower():
                has_sequential = True
                break
        if has_sequential:
            break
            
    checks.append({
        "name": "No common weak passwords",
        "passed": not is_common,
        "detail": "Known breached/common pattern" if is_common else "Not in top common dictionary"
    })
    checks.append({
        "name": "No repetitive characters",
        "passed": not has_repeated,
        "detail": "Contains repeated triplets (e.g. aaa)" if has_repeated else "No severe repetition"
    })
    checks.append({
        "name": "No sequential keyboard runs",
        "passed": not has_sequential,
        "detail": "Contains keyboard sequences (e.g. 123, qwe)" if has_sequential else "No simple keyboard runs"
    })

    entropy_bits = calculate_keyspace_entropy(password)
    
    # Calculate score from 0 to 100
    score = 0
    if length >= 8: score += 15
    if length >= 12: score += 15
    if length >= 16: score += 10
    if has_upper: score += 15
    if has_lower: score += 15
    if has_digits: score += 15
    if has_symbols: score += 15
    
    if is_common:
        score = min(score, 10)
    if has_repeated:
        score = max(0, score - 15)
    if has_sequential:
        score = max(0, score - 10)
        
    score = max(0, min(100, score))
    
    if score >= 85 and length >= 12:
        strength = "VERY_STRONG"
    elif score >= 65 and length >= 10:
        strength = "STRONG"
    elif score >= 45:
        strength = "FAIR"
    elif score >= 25:
        strength = "WEAK"
    else:
        strength = "VERY_WEAK"
        
    recommendations = []
    if length < 12:
        recommendations.append("Increase length to at least 12-16 characters (length exponentially increases entropy).")
    if not has_upper:
        recommendations.append("Add uppercase letters (A-Z).")
    if not has_lower:
        recommendations.append("Add lowercase letters (a-z).")
    if not has_digits:
        recommendations.append("Include numerical digits (0-9).")
    if not has_symbols:
        recommendations.append("Include special symbols (e.g., !@#$%^&*).")
    if is_common:
        recommendations.append("Avoid common dictionary words and well-known leaked passwords.")
    if has_sequential:
        recommendations.append("Avoid sequential keyboard patterns like '12345', 'qwerty', or 'abc'.")
    if has_repeated:
        recommendations.append("Avoid repeating the same character consecutive times.")
    if not recommendations:
        recommendations.append("Excellent password hygiene! Consider using a password manager and enabling 2FA.")

    return {
        "score": score,
        "strength": strength,
        "entropy_bits": entropy_bits,
        "shannon_entropy": calculate_shannon_entropy(password),
        "length": length,
        "checks": checks,
        "crack_time": estimate_crack_time(entropy_bits),
        "recommendations": recommendations
    }
