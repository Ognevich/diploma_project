import json
import os
from typing import Optional, Tuple
from enum import Enum


class KeyStatus(Enum):
    NEW = "new"              # First time seeing this user
    TRUSTED = "trusted"      # Key matches stored key
    CHANGED = "changed"      # Key changed (possible MITM!)
    VERIFIED = "verified"    # User manually verified


KEYS_DIR = "keys"
KEYS_FILE = os.path.join(KEYS_DIR, "known_keys.json")


def ensure_keys_dir():
    """Ensure keys directory exists"""
    if not os.path.exists(KEYS_DIR):
        os.makedirs(KEYS_DIR)


class KeyStore:
    def __init__(self, keys_file: str = KEYS_FILE):
        ensure_keys_dir()
        self.__keys_file = keys_file
        self.__keys = self.__load_keys()

    def __load_keys(self) -> dict:
        """Load known keys from file"""
        if os.path.exists(self.__keys_file):
            try:
                with open(self.__keys_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}

    def __save_keys(self):
        """Save known keys to file"""
        with open(self.__keys_file, 'w') as f:
            json.dump(self.__keys, f, indent=2)

    def check_key(self, username: str, public_key: str) -> Tuple[KeyStatus, Optional[str]]:
        """
        Check if a user's key is known and matches.
        Returns (status, old_key_if_changed)
        """
        if username not in self.__keys:
            return (KeyStatus.NEW, None)
        
        stored = self.__keys[username]
        stored_key = stored.get("public_key")
        
        if stored_key == public_key:
            status = KeyStatus.VERIFIED if stored.get("verified") else KeyStatus.TRUSTED
            return (status, None)
        else:
            return (KeyStatus.CHANGED, stored_key)

    def store_key(self, username: str, public_key: str, verified: bool = False):
        """Store a user's public key"""
        self.__keys[username] = {
            "public_key": public_key,
            "verified": verified
        }
        self.__save_keys()

    def mark_verified(self, username: str) -> bool:
        """Mark a user's key as verified"""
        if username in self.__keys:
            self.__keys[username]["verified"] = True
            self.__save_keys()
            return True
        return False

    def is_verified(self, username: str) -> bool:
        """Check if user's key is verified"""
        if username in self.__keys:
            return self.__keys[username].get("verified", False)
        return False

    def get_stored_key(self, username: str) -> Optional[str]:
        """Get stored public key for a user"""
        if username in self.__keys:
            return self.__keys[username].get("public_key")
        return None

    def delete_key(self, username: str) -> bool:
        """Delete a stored key (for accepting new key after change)"""
        if username in self.__keys:
            del self.__keys[username]
            self.__save_keys()
            return True
        return False
