from ..core.base import PGPObject
from ..core.types import PGPType


class PGPKeyRing(PGPObject):
    """Anillo de claves PGP (múltiples claves en un archivo)"""
    
    def __init__(self, content):
        super().__init__(content)
        
        # Colección de claves
        self.keys = []  # Lista de PGPSecretKey/PGPPublicKey
        self.secret_keys = []  # Solo claves secretas
        self.public_keys = []  # Solo claves públicas
        
        # Estadísticas
        self.total_keys = 0
        self.secret_key_count = 0
        self.public_key_count = 0
        self.subkey_count = 0
        
        # Estado del keyring
        self.has_secret_keys = False
        self.has_public_keys = False
        self.is_mixed_keyring = False  # Contiene ambos tipos
        
        # Información de los usuarios
        self.unique_user_ids = []  # User IDs únicos en el keyring
        self.user_count = 0
        
        # Fechas del keyring
        self.oldest_key_date = None  # Fecha de la clave más antigua
        self.newest_key_date = None  # Fecha de la clave más nueva
        
        # Estadísticas de algoritmos
        self.algorithms_used = {}  # Diccionario: algoritmo -> count
        self.key_sizes = {}  # Diccionario: tamaño -> count
        
        # Estado de las claves
        self.usable_keys = 0  # Claves no revocadas/expiradas
        self.revoked_keys = 0
        self.expired_keys = 0
        
        # Parse basic attributes for forensic analysis
        self._parse_basic_attributes()
        
    def get_type(self):
        return PGPType.KEYRING
    
    def _parse_basic_attributes(self):
        """Parse basic attributes needed for forensic analysis"""
        import hashlib
        from ..parsers.binary_parser import BinaryPGPParser
        
        if not self.content:
            return
        
        try:
            # Try ASCII armor first
            content_str = self.content.decode('utf-8', errors='ignore')
            
            # Check if this looks like ASCII armor keyring
            is_ascii_armor = any(header in content_str for header in [
                "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                "-----BEGIN PGP PRIVATE KEY BLOCK-----"
            ])
            
            if is_ascii_armor:
                # ASCII ARMOR KEYRING PARSING
                # Generate forensic keyring ID based on content hash
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                self.keyring_id = content_hash
                
                # Basic detection of keyring type
                if "PRIVATE KEY" in content_str:
                    self.has_secret_keys = True
                if "PUBLIC KEY" in content_str:
                    self.has_public_keys = True
                    
                self.is_mixed_keyring = self.has_secret_keys and self.has_public_keys
                
                # Estimate key count (very basic)
                key_count = content_str.count("-----BEGIN PGP")
                self.total_keys = key_count
                
            else:
                # BINARY KEYRING PARSING
                binary_info = BinaryPGPParser.extract_basic_info(self.content)
                if binary_info:
                    # For binary keyrings, generate forensic ID
                    self.keyring_id = binary_info['fingerprint']
                    
                    # Basic detection (would need more sophisticated parsing)
                    self.total_keys = 1  # Assume at least one key
                    self.has_secret_keys = True  # Assume for forensic purposes
                
        except Exception:
            # If parsing fails, generate minimal forensic data
            if self.content:
                content_hash = hashlib.sha1(self.content).hexdigest().upper()
                self.keyring_id = content_hash
    
    def get_key_by_id(self, key_id):
        """Busca una clave por su Key ID"""
        for key in self.keys:
            if key.key_id == key_id or key.long_key_id == key_id:
                return key
        return None
    
    def get_keys_by_user_id(self, user_id):
        """Busca claves que contengan un User ID específico"""
        matching_keys = []
        for key in self.keys:
            if user_id in key.user_ids:
                matching_keys.append(key)
        return matching_keys
    
    def get_usable_keys(self):
        """Retorna solo las claves usables (no revocadas/expiradas)"""
        return [key for key in self.keys if hasattr(key, 'is_usable') and key.is_usable()]
    
    def to_dict(self):
        """Convierte a diccionario con campos específicos de KeyRing"""
        base_dict = super().to_dict()
        base_dict.update({
            'total_keys': self.total_keys,
            'secret_key_count': self.secret_key_count,
            'public_key_count': self.public_key_count,
            'subkey_count': self.subkey_count,
            'has_secret_keys': self.has_secret_keys,
            'has_public_keys': self.has_public_keys,
            'is_mixed_keyring': self.is_mixed_keyring,
            'unique_user_ids': self.unique_user_ids,
            'user_count': self.user_count,
            'oldest_key_date': self.oldest_key_date.isoformat() if self.oldest_key_date else None,
            'newest_key_date': self.newest_key_date.isoformat() if self.newest_key_date else None,
            'algorithms_used': self.algorithms_used,
            'key_sizes': self.key_sizes,
            'usable_keys': self.usable_keys,
            'revoked_keys': self.revoked_keys,
            'expired_keys': self.expired_keys,
            'key_list': [key.to_dict() for key in self.keys]
        })
        return base_dict
    
    def __str__(self):
        return f"PGPKeyRing(total={self.total_keys}, secret={self.secret_key_count}, public={self.public_key_count}, users={self.user_count})"