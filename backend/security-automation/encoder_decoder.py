#!/usr/bin/env python3
"""
================================================================================
ENCODING/DECODING UTILITIES
================================================================================
Purpose: Learn various encoding schemes used in cybersecurity

CONCEPTS COVERED:
- Base64 encoding/decoding
- URL encoding
- Hex encoding
- HTML entities
- Unicode normalization

COMMON USE CASES:
- Data transmission
- Obfuscation (not security!)
- Web development
- Penetration testing
================================================================================
"""

import base64
import urllib.parse
import html
import binascii
import string


def encode_base64(data):
    """
    Encode data to Base64.
    
    BASE64 CONCEPT:
    - Converts binary to ASCII using 64 characters (A-Z, a-z, 0-9, +, /)
    - Every 3 bytes becomes 4 Base64 characters
    - Padding with '=' to ensure length is multiple of 4
    - Used in: email, URLs (modified), data URLs, certificate files
    
    Example: "Hello" -> "SGVsbG8="
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    return base64.b64encode(data).decode('ascii')


def decode_base64(data):
    """
    Decode Base64 to original data.
    
    WARNING: Can decode anything - doesn't mean it's Base64!
    """
    try:
        if isinstance(data, str):
            data = data.encode('ascii')
        return base64.b64decode(data).decode('utf-8')
    except Exception as e:
        return f"Error: {e}"


def encode_url(data):
    """
    URL encode (percent encoding).
    
    URL ENCODING CONCEPT:
    - Characters outside ASCII are percent-encoded
    - Spaces become %20
    - Special chars like ? & = are encoded
    - Used in query strings and form data
    
    RFC 3986 standard
    """
    return urllib.parse.quote(data, safe='')


def decode_url(data):
    """
    URL decode.
    """
    return urllib.parse.unquote(data)


def encode_hex(data):
    """
    Encode to hexadecimal.
    
    HEX CONCEPT:
    - Base 16: uses 0-9 and A-F
    - Each byte becomes 2 hex chars
    - Common in: malware analysis, memory addresses, debugging
    
    Example: "Hi" -> "4869"
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    return binascii.hexlify(data).decode('ascii')


def decode_hex(data):
    """
    Decode from hexadecimal.
    """
    try:
        return binascii.unhexlify(data).decode('utf-8')
    except Exception as e:
        return f"Error: {e}"


def encode_html(data):
    """
    Encode HTML entities.
    
    HTML ENTITY CONCEPT:
    - < becomes &lt;
    - > becomes &gt;
    - " becomes &quot;
    - & becomes &amp;
    - Used to prevent XSS and display special chars
    
    Essential for: preventing XSS, displaying user input
    """
    return html.escape(data)


def decode_html(data):
    """
    Decode HTML entities.
    """
    return html.unescape(data)


def encode_rot13(data):
    """
    ROT13 cipher - letter substitution.
    
    ROT13 CONCEPT:
    - Each letter replaced with one 13 positions away
    - Self-inverse: ROT13(ROT13(x)) = x
    - NOT security - just obfuscation
    - Sometimes used in CTF challenges
    
    Caesar cipher with shift of 13
    """
    result = []
    for char in data:
        if char.isalpha():
            # Determine ASCII offset (uppercase vs lowercase)
            base = ord('A') if char.isupper() else ord('a')
            # ROT13: shift by 13, wrap around alphabet
            result.append(chr((ord(char) - base + 13) % 26 + base))
        else:
            result.append(char)
    return ''.join(result)


def binary_to_text(binary):
    """
    Convert binary string to text.
    
    Example: "01001000 01101001" -> "Hi"
    """
    try:
        # Remove spaces and split into 8-bit chunks
        binary = binary.replace(' ', '')
        chars = [binary[i:i+8] for i in range(0, len(binary), 8)]
        return ''.join(chr(int(c, 2)) for c in chars)
    except Exception as e:
        return f"Error: {e}"


def text_to_binary(text):
    """
    Convert text to binary string.
    
    Example: "Hi" -> "01001000 01101001"
    """
    return ' '.join(format(ord(c), '08b') for c in text)


def detect_encoding(data):
    """
    Attempt to detect what encoding was used.
    
    NOTE: This is heuristic and may not be accurate!
    """
    results = []
    
    # Try Base64
    if len(data) >= 4:
        # Base64 uses only specific characters
        base64_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
        if all(c in base64_chars or c.isspace() for c in data.strip()):
            results.append("Possible Base64")
    
    # Try Hex
    if len(data) >= 2:
        try:
            int(data, 16)
            results.append("Possible Hex")
        except ValueError:
            pass
    
    # Try URL encoded
    if '%' in data and len(data) >= 3:
        results.append("Possible URL encoded")
    
    # Try HTML entities
    if '&' in data and ';' in data:
        results.append("Possible HTML entities")
    
    return results if results else ["Unknown encoding"]


def interactive_menu():
    """
    Interactive menu for encoding/decoding operations.
    """
    while True:
        print("\n" + "=" * 50)
        print("ENCODING/DECODING TOOL")
        print("=" * 50)
        print("1. Base64 Encode")
        print("2. Base64 Decode")
        print("3. URL Encode")
        print("4. URL Decode")
        print("5. Hex Encode")
        print("6. Hex Decode")
        print("7. HTML Entity Encode")
        print("8. HTML Entity Decode")
        print("9. ROT13")
        print("10. Text <-> Binary")
        print("11. Detect Encoding")
        print("0. Exit")
        print("=" * 50)
        
        choice = input("\nSelect option: ").strip()
        
        if choice == '0':
            break
        
        data = input("Enter data: ").strip()
        
        try:
            if choice == '1':
                print(f"Result: {encode_base64(data)}")
            elif choice == '2':
                print(f"Result: {decode_base64(data)}")
            elif choice == '3':
                print(f"Result: {encode_url(data)}")
            elif choice == '4':
                print(f"Result: {decode_url(data)}")
            elif choice == '5':
                print(f"Result: {encode_hex(data)}")
            elif choice == '6':
                print(f"Result: {decode_hex(data)}")
            elif choice == '7':
                print(f"Result: {encode_html(data)}")
            elif choice == '8':
                print(f"Result: {decode_html(data)}")
            elif choice == '9':
                print(f"Result: {encode_rot13(data)}")
            elif choice == '10':
                print(f"Binary: {text_to_binary(data)}")
            elif choice == '11':
                print(f"Possible encodings: {detect_encoding(data)}")
        except Exception as e:
            print(f"Error: {e}")
        
        input("\nPress Enter to continue...")


if __name__ == '__main__':
    interactive_menu()
