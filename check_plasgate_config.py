import os
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def configured(name):
    value = os.getenv(name)
    if not value:
        print(f"{name}: MISSING")
        return
    print(f"{name}: SET ({len(value)} characters)")


print(f"env file: {'present' if (BASE_DIR / '.env').exists() else 'MISSING'}")
print(f"OTP_DELIVERY: {os.getenv('OTP_DELIVERY', 'MISSING')}")
configured("PLASGATE_PRIVATE_KEY")
configured("PLASGATE_SECRET_KEY")
configured("PLASGATE_SENDER_ID")
