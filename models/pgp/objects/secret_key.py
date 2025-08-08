from ..core.base import PGPObject
from ..core.types import PGPType


class PGPSecretKey(PGPObject):
    """Clave privada/secreta PGP (Packet Tag 5)"""
    
    def __init__(self, content):
        super().__init__(content)
        
        # Identificación de la clave (RFC 4880 Section 12.2)
        self.fingerprint = None  # Fingerprint completo (20 bytes SHA-1, formato hex)
        # Generado como: SHA1(0x99 + packet_length + version + creation_time + algorithm + key_material)
        # Contiene: marker(1) + length(2) + version(1) + timestamp(4) + algorithm(1) + material_público(variable)
        # Ejemplo: "1234567890ABCDEF1234567890ABCDEF12345678" (40 hex chars)
        
        self.long_key_id = None  # Long Key ID (últimos 8 bytes del fingerprint, 16 hex chars)
        # Extracción: fingerprint[-16:] → "1234567890ABCDEF"
        # Propósito: Identificación más precisa que key_id, menor probabilidad de colisión
        
        self.key_id = None  # Key ID (últimos 4 bytes del fingerprint, 8 hex chars)  
        # Extracción: fingerprint[-8:] → "90ABCDEF"
        # Propósito: Identificación práctica para uso diario (gpg -r KeyID)
        # Jerarquía: fingerprint → long_key_id → key_id
        
        # Información del usuario
        self.user_ids = []  # Lista de User IDs (nombre, email, comentario)
        self.primary_user_id = None  # User ID principal
        
        # Propiedades criptográficas
        self.algorithm = None  # Algoritmo (RSA, DSA, ECDSA, etc.)
        self.key_size = None  # Tamaño en bits
        self.curve_name = None  # Para claves ECDSA/ECDH
        
        # Fechas importantes
        self.creation_date = None  # Fecha de creación
        self.expiration_date = None  # Fecha de expiración (None si no expira)
        
        # Estado de la clave
        self.is_revoked = False  # Si está revocada
        self.is_expired = False  # Si está expirada
        self.is_valid = True  # Si es válida
        
        # Capacidades de la clave
        self.can_sign = False  # Puede firmar
        self.can_encrypt = False  # Puede cifrar
        self.can_certify = False  # Puede certificar otras claves
        self.can_authenticate = False  # Puede autenticar
        
        # Subclaves
        self.subkeys = []  # Lista de subclaves asociadas
        self.subkey_count = 0
        
        # Firmas
        self.signatures = []  # Lista de firmas en esta clave
        self.self_signatures = []  # Auto-firmas
        
        # Protección con contraseña
        self.is_protected = False  # Si está protegida con passphrase
        self.s2k_usage = None  # Uso de String-to-Key (0=sin protección, 254=con protección, etc.)
        self.s2k_algorithm = None  # Algoritmo S2K (0=simple, 1=salted, 3=iterated+salted)
        self.s2k_hash_algorithm = None  # Algoritmo hash para S2K (SHA1, SHA256, etc.)
        self.s2k_salt = None  # Salt para S2K (8 bytes)
        self.s2k_iterations = None  # Número de iteraciones (si aplica)
        self.cipher_algorithm = None  # Algoritmo de cifrado del material privado
        self.iv = None  # Vector de inicialización
        self.encrypted_data = None  # Material privado cifrado
        self.passphrase = None  # Passphrase (solo si se obtuvo durante análisis forense)
        
        # Parse basic attributes for forensic analysis
        self._parse_basic_attributes()
        
    def get_type(self):
        return PGPType.SECRET_KEY
    
    def _parse_basic_attributes(self):
        """Parse basic attributes needed for forensic analysis"""
        import hashlib
        import re
        from ..parsers.binary_parser import BinaryPGPParser
        
        if not self.content:
            return
        
        try:
            # Try ASCII armor first
            content_str = self.content.decode('utf-8', errors='ignore')
            
            # Check if this looks like ASCII armor PGP
            is_ascii_armor = any(header.decode() in content_str for header in [
                b"-----BEGIN PGP PRIVATE KEY BLOCK-----",
                b"-----BEGIN PGP PUBLIC KEY BLOCK-----"
            ])
            
            if is_ascii_armor or 'BEGIN PGP' in content_str:
                # ASCII ARMOR PARSING
                # Generate a forensic fingerprint based on content hash
                # This is not a real PGP fingerprint but allows forensic tracking
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                self.fingerprint = content_hash
                self.derive_ids_from_fingerprint()
                
                # Set basic capabilities for secret keys
                self.can_sign = True
                self.can_certify = True
                self.can_encrypt = True
                
                # Basic algorithm detection
                if 'RSA' in content_str.upper():
                    self.algorithm = 'RSA'
                elif 'DSA' in content_str.upper():
                    self.algorithm = 'DSA'
                else:
                    self.algorithm = 'UNKNOWN'
                
                # Extract user ID if present
                user_id_match = re.search(r'([^<\s]+(?:\s+[^<\s]+)*)\s*<([^>]+)>', content_str)
                if user_id_match:
                    name, email = user_id_match.groups()
                    self.primary_user_id = f"{name} <{email}>"
                    self.user_ids = [self.primary_user_id]
                
                # Set as valid for forensic analysis
                self.is_valid = True
                
            else:
                # BINARY PARSING
                binary_info = BinaryPGPParser.extract_basic_info(self.content)
                if binary_info:
                    self.fingerprint = binary_info['fingerprint']
                    self.derive_ids_from_fingerprint()
                    
                    self.algorithm = binary_info['algorithm']
                    self.key_size = binary_info['key_size']
                    
                    # Set creation date if available
                    if binary_info['creation_date']:
                        from datetime import datetime
                        self.creation_date = datetime.fromtimestamp(binary_info['creation_date'])
                    
                    # Extract user IDs from binary
                    user_ids = BinaryPGPParser.extract_user_ids(self.content)
                    if user_ids:
                        self.user_ids = user_ids
                        self.primary_user_id = user_ids[0]
                    
                    # Set capabilities for secret keys
                    self.can_sign = True
                    self.can_certify = True
                    self.can_encrypt = True
                    self.is_valid = True
                
        except Exception:
            # If parsing fails, generate minimal forensic data
            if self.content:
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                self.fingerprint = content_hash
                self.derive_ids_from_fingerprint()
    
    def is_usable(self):
        """Determina si la clave es usable (no revocada, no expirada)"""
        return not self.is_revoked and not self.is_expired and self.is_valid
    
    def get_protection_level(self):
        """Determina el nivel de protección de la clave"""
        if not self.is_protected:
            return "unprotected"
        
        if self.s2k_algorithm == 0:
            return "weak"  # Simple S2K
        elif self.s2k_algorithm == 1:
            return "medium"  # Salted S2K
        elif self.s2k_algorithm == 3:
            return "strong"  # Iterated and Salted S2K
        else:
            return "unknown"
    
    def requires_passphrase(self):
        """Determina si se necesita passphrase para usar la clave"""
        return self.is_protected and self.passphrase is None
    
    def derive_ids_from_fingerprint(self):
        """
        Deriva los Key IDs desde el fingerprint según RFC 4880
        
        Jerarquía: fingerprint → long_key_id → key_id
        - fingerprint: Hash SHA-1 completo (40 hex chars)
        - long_key_id: Últimos 16 hex chars del fingerprint
        - key_id: Últimos 8 hex chars del fingerprint
        """
        if self.fingerprint and len(self.fingerprint) == 40:
            self.long_key_id = self.fingerprint[-16:]
            self.key_id = self.fingerprint[-8:]
    
    def validate_id_consistency(self):
        """Valida que los IDs sean consistentes con el fingerprint"""
        if not self.fingerprint:
            return False
        
        expected_long_id = self.fingerprint[-16:]
        expected_key_id = self.fingerprint[-8:]
        
        return (self.long_key_id == expected_long_id and 
                self.key_id == expected_key_id)
    
    def to_dict(self):
        """Convierte a diccionario con campos específicos de SecretKey"""
        base_dict = super().to_dict()
        base_dict.update({
            'key_id': self.key_id,
            'long_key_id': self.long_key_id,
            'fingerprint': self.fingerprint,
            'user_ids': self.user_ids,
            'primary_user_id': self.primary_user_id,
            'algorithm': self.algorithm,
            'key_size': self.key_size,
            'curve_name': self.curve_name,
            'creation_date': self.creation_date.isoformat() if self.creation_date else None,
            'expiration_date': self.expiration_date.isoformat() if self.expiration_date else None,
            'is_revoked': self.is_revoked,
            'is_expired': self.is_expired,
            'is_valid': self.is_valid,
            'capabilities': {
                'sign': self.can_sign,
                'encrypt': self.can_encrypt,
                'certify': self.can_certify,
                'authenticate': self.can_authenticate
            },
            'subkey_count': self.subkey_count,
            'signature_count': len(self.signatures),
            'is_usable': self.is_usable(),
            'protection': {
                'is_protected': self.is_protected,
                's2k_usage': self.s2k_usage,
                's2k_algorithm': self.s2k_algorithm,
                's2k_hash_algorithm': self.s2k_hash_algorithm,
                's2k_salt': self.s2k_salt.hex() if self.s2k_salt else None,
                's2k_iterations': self.s2k_iterations,
                'cipher_algorithm': self.cipher_algorithm,
                'iv': self.iv.hex() if self.iv else None,
                'has_passphrase': self.passphrase is not None,
                'protection_level': self.get_protection_level(),
                'requires_passphrase': self.requires_passphrase()
            }
        })
        return base_dict
    
    def __str__(self):
        key_id_str = self.key_id[-8:] if self.key_id else "Unknown"
        user_str = self.primary_user_id or "No User ID"
        return f"PGPSecretKey(id={key_id_str}, user='{user_str}', usable={self.is_usable()})"