from enum import Enum


class PGPFormat(Enum):
    ASCII = "ascii"
    BINARY = "binary"


class PGPPacketType(Enum):
    """RFC 4880 Packet Tags - Section 4.3"""
    PUBLIC_KEY_ENCRYPTED_SESSION_KEY = 1
    SIGNATURE = 2
    SYMMETRIC_KEY_ENCRYPTED_SESSION_KEY = 3
    ONE_PASS_SIGNATURE = 4
    SECRET_KEY = 5
    PUBLIC_KEY = 6
    SECRET_SUBKEY = 7
    COMPRESSED_DATA = 8
    SYMMETRICALLY_ENCRYPTED_DATA = 9
    LITERAL_DATA = 11
    TRUST = 12
    USER_ID = 13
    PUBLIC_SUBKEY = 14
    USER_ATTRIBUTE = 17
    SYM_ENCRYPTED_INTEGRITY_PROTECTED_DATA = 18
    MODIFICATION_DETECTION_CODE = 19


class PGPType(Enum):
    """Conceptual types for PGP files based on RFC 4880"""
    SECRET_KEY = "secret_key"
    PUBLIC_KEY = "public_key"
    KEYRING = "keyring"
    SIGNED_MESSAGE = "signed_message"
    MESSAGE = "message"
    SIGNATURE = "signature"
    UNKNOWN = "unknown"