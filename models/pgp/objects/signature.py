from ..core.base import PGPObject
from ..core.types import PGPType
from enum import Enum


class SignatureType(Enum):
    """Tipos de firma según RFC 4880 Section 5.2.1"""
    BINARY_DOCUMENT = 0x00
    CANONICAL_TEXT = 0x01
    STANDALONE = 0x02
    GENERIC_CERT_UID = 0x10
    PERSONA_CERT_UID = 0x11
    CASUAL_CERT_UID = 0x12
    POSITIVE_CERT_UID = 0x13
    SUBKEY_BINDING = 0x18
    PRIMARY_KEY_BINDING = 0x19
    SIGNATURE_DIRECTLY_ON_KEY = 0x1F
    KEY_REVOCATION = 0x20
    SUBKEY_REVOCATION = 0x28
    CERT_REVOCATION = 0x30
    TIMESTAMP = 0x40
    THIRD_PARTY_CONFIRMATION = 0x50


class HashAlgorithm(Enum):
    """Algoritmos de hash según RFC 4880"""
    MD5 = 1
    SHA1 = 2
    RIPEMD160 = 3
    SHA256 = 8
    SHA384 = 9
    SHA512 = 10
    SHA224 = 11


class PGPSignature(PGPObject):
    """Firma PGP (Packet Tag 2)"""
    
    def __init__(self, content):
        super().__init__(content)
        
        # Identificación de la firma y del firmante (RFC 4880)
        self.signature_id = None  # ID único de esta firma específica
        
        # Identificación del firmante (jerarquía: fingerprint → long_key_id → key_id)
        self.signer_fingerprint = None  # Fingerprint completo del firmante (20 bytes SHA-1, 40 hex chars)
        # Generado como: SHA1(0x99 + packet_length + version + creation_time + algorithm + key_material)
        # Identifica de forma única y definitiva la clave que creó esta firma
        
        self.signer_long_key_id = None  # Long Key ID del firmante (últimos 8 bytes del fingerprint)
        # Extracción: signer_fingerprint[-16:] → Identificación más precisa que key_id
        
        self.signer_key_id = None  # Key ID del firmante (últimos 4 bytes del fingerprint)
        # Extracción: signer_fingerprint[-8:] → Identificación práctica para logs y mensajes
        
        # Tipo y algoritmos
        self.signature_type = None  # SignatureType enum
        self.signature_type_name = None  # Nombre legible del tipo
        self.hash_algorithm = None  # HashAlgorithm enum
        self.public_key_algorithm = None  # Algoritmo de la clave pública
        
        # Fechas y validez
        self.creation_time = None  # Cuándo se creó la firma
        self.expiration_time = None  # Cuándo expira (None si no expira)
        self.is_expired = False
        self.is_valid = None  # True/False/None (no verificada)
        
        # Información del firmante
        self.signer_user_id = None  # User ID del firmante si está disponible
        self.issuer_fingerprint = None  # Fingerprint del emisor
        
        # Información del documento firmado
        self.signed_data_hash = None  # Hash del documento firmado
        self.signed_file_name = None  # Nombre del archivo firmado (si aplica)
        self.signed_timestamp = None  # Timestamp del documento
        
        # Propiedades de la firma
        self.is_certification = False  # Es una certificación de clave
        self.is_revocation = False  # Es una firma de revocación
        self.is_self_signature = False  # Auto-firma
        self.is_third_party = False  # Firma de terceros
        
        # Metadatos adicionales
        self.signature_version = None  # Versión del formato de firma
        self.notation_data = {}  # Datos de notación
        self.policy_url = None  # URL de política
        self.preferred_algorithms = {}  # Algoritmos preferidos
        
        # Información técnica
        self.signature_bytes = None  # Bytes de la firma en sí
        self.hash_left16 = None  # Primeros 16 bits del hash
        
        # Parse basic attributes for forensic analysis
        self._parse_basic_attributes()
        
    def get_type(self):
        return PGPType.SIGNATURE
    
    def _parse_basic_attributes(self):
        """Parse basic attributes needed for forensic analysis"""
        import hashlib
        from ..parsers.binary_parser import BinaryPGPParser
        
        if not self.content:
            return
        
        try:
            # Try ASCII armor first
            content_str = self.content.decode('utf-8', errors='ignore')
            
            # Check if this looks like ASCII armor PGP signature
            is_ascii_armor = any(header in content_str for header in [
                "-----BEGIN PGP SIGNATURE-----",
                "-----BEGIN PGP SIGNED MESSAGE-----"
            ])
            
            if is_ascii_armor:
                # ASCII ARMOR SIGNATURE PARSING
                # Generate forensic signature ID based on content hash
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                self.signature_id = content_hash
                
                # Basic type detection
                if "SIGNED MESSAGE" in content_str:
                    self.signature_type_name = "Clear Text Signature"
                else:
                    self.signature_type_name = "Detached Signature"
                
                # Set as valid for forensic analysis
                self.is_valid = None  # Unknown until verified
                
            else:
                # BINARY SIGNATURE PARSING
                binary_info = BinaryPGPParser.extract_basic_info(self.content)
                if binary_info:
                    # For binary signatures, generate forensic ID
                    self.signature_id = binary_info['fingerprint']
                    self.signature_type_name = "Binary Signature"
                    self.is_valid = None  # Unknown until verified
                
        except Exception:
            # If parsing fails, generate minimal forensic data
            if self.content:
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                self.signature_id = content_hash
    
    def is_document_signature(self):
        """Determina si es una firma de documento"""
        return self.signature_type in [SignatureType.BINARY_DOCUMENT, 
                                     SignatureType.CANONICAL_TEXT]
    
    def is_key_signature(self):
        """Determina si es una firma relacionada con claves"""
        return self.is_certification or self.is_revocation or \
               self.signature_type in [SignatureType.SUBKEY_BINDING,
                                     SignatureType.PRIMARY_KEY_BINDING,
                                     SignatureType.SIGNATURE_DIRECTLY_ON_KEY]
    
    def check_if_expired(self):
        """Verifica si la firma ha expirado (sin modificar el estado)"""
        if self.expiration_time:
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc)
            return now > self.expiration_time
        return False
    
    def derive_signer_ids_from_fingerprint(self):
        """
        Deriva los Key IDs del firmante desde su fingerprint según RFC 4880
        
        Jerarquía: signer_fingerprint → signer_long_key_id → signer_key_id
        - signer_fingerprint: Hash SHA-1 completo de la clave del firmante (40 hex chars)
        - signer_long_key_id: Últimos 16 hex chars del fingerprint del firmante
        - signer_key_id: Últimos 8 hex chars del fingerprint del firmante
        """
        if self.signer_fingerprint and len(self.signer_fingerprint) == 40:
            self.signer_long_key_id = self.signer_fingerprint[-16:]
            self.signer_key_id = self.signer_fingerprint[-8:]
    
    def validate_signer_id_consistency(self):
        """Valida que los IDs del firmante sean consistentes con su fingerprint"""
        if not self.signer_fingerprint:
            return False
        
        expected_long_id = self.signer_fingerprint[-16:]
        expected_key_id = self.signer_fingerprint[-8:]
        
        return (self.signer_long_key_id == expected_long_id and 
                self.signer_key_id == expected_key_id)
    
    def to_dict(self):
        """Convierte a diccionario con campos específicos de Signature"""
        base_dict = super().to_dict()
        base_dict.update({
            'signature_id': self.signature_id,
            'signer_key_id': self.signer_key_id,
            'signer_long_key_id': self.signer_long_key_id,
            'signer_fingerprint': self.signer_fingerprint,
            'signature_type': self.signature_type.value if self.signature_type else None,
            'signature_type_name': self.signature_type_name,
            'hash_algorithm': self.hash_algorithm.value if self.hash_algorithm else None,
            'hash_algorithm_name': self.hash_algorithm.name if self.hash_algorithm else None,
            'public_key_algorithm': self.public_key_algorithm,
            'creation_time': self.creation_time.isoformat() if self.creation_time else None,
            'expiration_time': self.expiration_time.isoformat() if self.expiration_time else None,
            'is_expired': self.is_expired,
            'is_valid': self.is_valid,
            'signer_user_id': self.signer_user_id,
            'signed_data_hash': self.signed_data_hash,
            'signed_file_name': self.signed_file_name,
            'properties': {
                'is_certification': self.is_certification,
                'is_revocation': self.is_revocation,
                'is_self_signature': self.is_self_signature,
                'is_third_party': self.is_third_party,
                'is_document_signature': self.is_document_signature(),
                'is_key_signature': self.is_key_signature()
            },
            'signature_version': self.signature_version,
            'notation_data': self.notation_data,
            'policy_url': self.policy_url,
            'hash_left16': self.hash_left16
        })
        return base_dict
    
    def __str__(self):
        signer = self.signer_key_id[-8:] if self.signer_key_id else "Unknown"
        sig_type = self.signature_type_name or "Unknown"
        return f"PGPSignature(signer={signer}, type={sig_type}, valid={self.is_valid})"