# mfa.py
import pyotp

def generate_totp_uri(secret: str, username: str) -> str:
    """
    Generate a provisioning URI for authenticator apps (e.g., Google Authenticator).
    Useful if you want to scan a QR code instead of the console print.
    """
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="MFA_App")

def generate_otp(secret: str) -> str:
    """
    Generate the current validity OTP for testing purposes.
    """
    totp = pyotp.TOTP(secret)
    return totp.now()

def verify_otp(secret: str, otp: str) -> bool:
    """
    Verify the user-provided OTP matches the expected value from the secret.
    """
    totp = pyotp.TOTP(secret)
    return totp.verify(otp)
