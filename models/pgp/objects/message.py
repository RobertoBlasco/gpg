from ..core.base import PGPObject
from ..core.types import PGPType


class PGPMessage(PGPObject):
    """Mensaje PGP (combinación de packets 1/3+9/18) - Solo lectura"""
    
    def __init__(self, content):
        super().__init__(content)
        
        # Información del cifrado
        self.encryption_type = None  # 'public_key' o 'symmetric'
        self.cipher_algorithm = None  # Algoritmo de cifrado usado
        self.compression_algorithm = None  # Algoritmo de compresión
        self.has_integrity_protection = False  # Si tiene protección de integridad
        
        # Información de las claves de cifrado (destinatarios)
        self.recipient_fingerprints = []  # Fingerprints completos de las claves públicas de destinatarios
        self.recipient_long_key_ids = []  # Long Key IDs de los destinatarios (últimos 16 hex del fingerprint)
        self.recipient_key_ids = []  # Key IDs de los destinatarios (últimos 8 hex del fingerprint)  
        self.recipient_count = 0  # Número de destinatarios
        self.session_key_packets = []  # Packets de clave de sesión
        
        # Información de las claves de firmado (si el mensaje está firmado)
        self.signer_fingerprints = []  # Fingerprints completos de las claves secretas que firmaron
        self.signer_long_key_ids = []  # Long Key IDs de los firmantes
        self.signer_key_ids = []  # Key IDs de los firmantes
        self.signer_count = 0  # Número de firmantes
        self.is_signed = False  # Si el mensaje contiene firmas
        self.is_encrypted = False  # Si el mensaje está cifrado
        
        # Información del contenido cifrado
        self.encrypted_data_size = None  # Tamaño de los datos cifrados
        self.original_filename = None  # Nombre original (si disponible)
        self.original_timestamp = None  # Timestamp original
        self.is_armored = False  # Si está en formato ASCII armor
        
        # Propiedades del cifrado
        self.uses_mdc = False  # Modification Detection Code
        self.is_symmetrically_encrypted = False  # Solo cifrado simétrico
        self.is_public_key_encrypted = False  # Cifrado con clave pública
        
        # Información técnica
        self.version = None  # Versión del formato
        self.partial_body_lengths = False  # Usa longitudes parciales
        
        # Estado del mensaje
        self.is_decryptable = None  # Si se puede descifrar (True/False/None)
        self.decryption_attempted = False  # Si se intentó descifrar
        
        # Parse basic attributes for forensic analysis
        self._parse_basic_attributes()
        
    def get_type(self):
        return PGPType.MESSAGE
    
    def _parse_basic_attributes(self):
        """Parse basic attributes needed for forensic analysis"""
        import hashlib
        from ..parsers.binary_parser import BinaryPGPParser
        
        if not self.content:
            return
        
        try:
            # Try ASCII armor first
            content_str = self.content.decode('utf-8', errors='ignore')
            
            # Check if this looks like ASCII armor PGP message
            is_ascii_armor = any(header in content_str for header in [
                "-----BEGIN PGP MESSAGE-----",
                "-----BEGIN PGP SIGNED MESSAGE-----"
            ])
            
            if is_ascii_armor:
                # ASCII ARMOR MESSAGE PARSING
                self.is_armored = True
                self.is_encrypted = True  # Assume encrypted for forensic purposes
                
                # Generate forensic fingerprint based on content hash
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                
                # For messages, we don't have a single fingerprint but create forensic ID
                self.message_id = content_hash
                
                # Basic detection
                if "SIGNED MESSAGE" in content_str:
                    self.is_signed = True
                
                # Set encryption type
                self.encryption_type = 'unknown'  # Would need deeper parsing
                
            else:
                # BINARY MESSAGE PARSING
                binary_info = BinaryPGPParser.extract_basic_info(self.content)
                if binary_info:
                    # For binary messages, generate forensic ID
                    self.message_id = binary_info['fingerprint']
                    self.is_encrypted = True  # Assume encrypted for forensic purposes
                    self.encryption_type = 'binary_unknown'
                
        except Exception:
            # If parsing fails, generate minimal forensic data
            if self.content:
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                self.message_id = content_hash
    
    def has_multiple_recipients(self):
        """Determina si el mensaje tiene múltiples destinatarios"""
        return len(self.recipient_fingerprints) > 1
    
    def has_multiple_signers(self):
        """Determina si el mensaje tiene múltiples firmantes"""
        return len(self.signer_fingerprints) > 1
    
    def is_for_recipient(self, key_id):
        """Verifica si el mensaje está cifrado para un destinatario específico (por key_id)"""
        return key_id in self.recipient_key_ids
    
    def is_for_recipient_fingerprint(self, fingerprint):
        """Verifica si el mensaje está cifrado para un destinatario específico (por fingerprint)"""
        return fingerprint in self.recipient_fingerprints
    
    def is_signed_by(self, key_id):
        """Verifica si el mensaje está firmado por una clave específica (por key_id)"""
        return key_id in self.signer_key_ids
    
    def is_signed_by_fingerprint(self, fingerprint):
        """Verifica si el mensaje está firmado por una clave específica (por fingerprint)"""
        return fingerprint in self.signer_fingerprints
    
    def get_encryption_summary(self):
        """Retorna un resumen del cifrado"""
        return {
            'type': self.encryption_type,
            'cipher': self.cipher_algorithm,
            'recipients': self.recipient_count,
            'has_integrity': self.has_integrity_protection,
            'is_armored': self.is_armored
        }
    
    def to_dict(self):
        """Convierte a diccionario con campos específicos de Message"""
        base_dict = super().to_dict()
        base_dict.update({
            'encryption_type': self.encryption_type,
            'cipher_algorithm': self.cipher_algorithm,
            'compression_algorithm': self.compression_algorithm,
            'has_integrity_protection': self.has_integrity_protection,
            'recipient_fingerprints': self.recipient_fingerprints,
            'recipient_long_key_ids': self.recipient_long_key_ids,
            'recipient_key_ids': self.recipient_key_ids,
            'recipient_count': self.recipient_count,
            'signer_fingerprints': self.signer_fingerprints,
            'signer_long_key_ids': self.signer_long_key_ids,
            'signer_key_ids': self.signer_key_ids,
            'signer_count': self.signer_count,
            'is_signed': self.is_signed,
            'is_encrypted': self.is_encrypted,
            'encrypted_data_size': self.encrypted_data_size,
            'original_filename': self.original_filename,
            'original_timestamp': self.original_timestamp.isoformat() if self.original_timestamp else None,
            'is_armored': self.is_armored,
            'properties': {
                'uses_mdc': self.uses_mdc,
                'is_symmetrically_encrypted': self.is_symmetrically_encrypted,
                'is_public_key_encrypted': self.is_public_key_encrypted,
                'has_multiple_recipients': self.has_multiple_recipients(),
                'has_multiple_signers': self.has_multiple_signers(),
                'partial_body_lengths': self.partial_body_lengths
            },
            'version': self.version,
            'is_decryptable': self.is_decryptable,
            'decryption_attempted': self.decryption_attempted,
            'encryption_summary': self.get_encryption_summary()
        })
        return base_dict
    
    def __str__(self):
        enc_type = self.encryption_type or "unknown"
        recipients = f"{self.recipient_count} recipients" if self.recipient_count > 0 else "no recipients"
        cipher = self.cipher_algorithm or "unknown cipher"
        return f"PGPMessage({enc_type}, {recipients}, {cipher})"