from .pgp_base import PGPObject, PGPType


class PGPPublicKey(PGPObject):
    """Clave pública PGP (Packet Tag 6)"""
    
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
        self.can_sign = False  # Puede verificar firmas
        self.can_encrypt = False  # Puede cifrar datos
        self.can_certify = False  # Puede certificar otras claves
        self.can_authenticate = False  # Puede autenticar
        
        # Subclaves
        self.subkeys = []  # Lista de subclaves públicas asociadas
        self.subkey_count = 0
        
        # Firmas y certificaciones
        self.signatures = []  # Lista de firmas en esta clave
        self.certifications = []  # Certificaciones de otros
        self.revocation_signatures = []  # Firmas de revocación
        
        # Confianza (si disponible)
        self.trust_level = None  # Nivel de confianza
        self.owner_trust = None  # Confianza en el propietario
        
    def get_type(self):
        return PGPType.PUBLIC_KEY
    
    
    def is_usable(self):
        """Determina si la clave es usable (no revocada, no expirada)"""
        return not self.is_revoked and not self.is_expired and self.is_valid
    
    def is_certified(self):
        """Determina si la clave tiene certificaciones válidas"""
        return len(self.certifications) > 0
    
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
        """Convierte a diccionario con campos específicos de PublicKey"""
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
            'certification_count': len(self.certifications),
            'trust_level': self.trust_level,
            'owner_trust': self.owner_trust,
            'is_usable': self.is_usable(),
            'is_certified': self.is_certified()
        })
        return base_dict
    
    def __str__(self):
        key_id_str = self.key_id[-8:] if self.key_id else "Unknown"
        user_str = self.primary_user_id or "No User ID"
        return f"PGPPublicKey(id={key_id_str}, user='{user_str}', certified={self.is_certified()})"