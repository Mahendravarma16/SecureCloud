from cryptography.fernet import Fernet
from flask import current_app

def get_cipher():
    """
    Returns a Fernet cipher object initialized with the app's secret encryption key.
    Fernet is an implementation of symmetric (secret key) authenticated cryptography.
    Under the hood, it uses 128-bit AES in CBC mode and PKCS7 padding, 
    with HMAC using SHA256 for authentication.
    """
    key = current_app.config['ENCRYPTION_KEY']
    if not key:
        raise ValueError("ENCRYPTION_KEY is not set in configuration!")
    
    # Ensure key is bytes, as Fernet requires bytes
    if isinstance(key, str):
        key = key.encode()
        
    return Fernet(key)

def encrypt_file_data(data: bytes) -> bytes:
    """Encrypts raw file bytes using AES."""
    cipher = get_cipher()
    return cipher.encrypt(data)

def decrypt_file_data(encrypted_data: bytes) -> bytes:
    """Decrypts AES encrypted bytes back to original raw data."""
    cipher = get_cipher()
    return cipher.decrypt(encrypted_data)
