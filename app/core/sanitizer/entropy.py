import math
from collections import Counter

def shannon_entropy(text: str) -> float:
    """Hitung entropy dalam bit per karakter. Semakin tinggi, semakin 'acak'."""
    if not text:
        return 0.0
    length = len(text)
    freq = Counter(text)  # hitung berapa kali tiap karakter muncul
    entropy = 0.0
    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy
