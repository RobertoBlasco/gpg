"""
PGPArtifact - Unidad básica de artefacto PGP forense
"""
from datetime import datetime
from enum import Enum


class ArtifactType(Enum):
    """Tipos de artefactos PGP forenses"""
    KEY = "key"
    SIGNED_FILE = "signed_file"
    ENCRYPTED_FILE = "encrypted_file"


class KeyType(Enum):
    """Tipos de claves PGP"""
    PUBLIC = "public"
    SECRET = "secret"


class PGPArtifact:
    """
    Unidad básica de artefacto PGP forense
    
    Representa un elemento específico encontrado en un archivo:
    - Una clave individual (principal o subclave)
    - Un archivo cifrado con una clave específica
    - Un archivo firmado por una clave específica
    """
    
    def __init__(self, source_file, artifact_type, fingerprint, **kwargs):
        # Campos obligatorios
        self.source_file = source_file      # Archivo origen
        self.artifact_type = artifact_type  # ArtifactType enum
        self.fingerprint = fingerprint      # Fingerprint de la clave PGP (identificador principal)
        
        # Campos específicos para claves
        self.key_type = kwargs.get('key_type')           # KeyType enum (para keys)
        self.is_primary = kwargs.get('is_primary', True) # Si es clave principal
        
        # Campos específicos para archivos firmados/cifrados
        self.signature_keys = kwargs.get('signature_keys', [])  # Lista fingerprints (para firmados)
        self.encryption_keys = kwargs.get('encryption_keys', []) # Lista fingerprints (para cifrados)
        
        # Metadatos adicionales derivados
        self.key_id = kwargs.get('key_id')          # Key ID derivado del fingerprint (últimos 8 chars)
        self.long_key_id = kwargs.get('long_key_id') # Long Key ID derivado (últimos 16 chars)
        self.user_id = kwargs.get('user_id')
        self.algorithm = kwargs.get('algorithm')
        self.key_size = kwargs.get('key_size')
        self.creation_date = kwargs.get('creation_date')
        self.expiration_date = kwargs.get('expiration_date')
        
        # Metadatos forenses
        self.discovery_time = datetime.now()
        self.forensic_significance = kwargs.get('forensic_significance')
        self.file_size = kwargs.get('file_size')
        self.file_hash = kwargs.get('file_hash')
        
    def to_dict(self):
        """Convierte el artefacto a diccionario para serialización"""
        return {
            'source_file': self.source_file,
            'artifact_type': self.artifact_type.value if isinstance(self.artifact_type, ArtifactType) else self.artifact_type,
            'fingerprint': self.fingerprint,
            'key_id': self.key_id,
            'long_key_id': self.long_key_id,
            'key_type': self.key_type.value if isinstance(self.key_type, KeyType) else self.key_type,
            'is_primary': self.is_primary,
            'signature_keys': self.signature_keys,
            'encryption_keys': self.encryption_keys,
            'user_id': self.user_id,
            'algorithm': self.algorithm,
            'key_size': self.key_size,
            'creation_date': self.creation_date.isoformat() if self.creation_date else None,
            'expiration_date': self.expiration_date.isoformat() if self.expiration_date else None,
            'discovery_time': self.discovery_time.isoformat(),
            'forensic_significance': self.forensic_significance,
            'file_size': self.file_size,
            'file_hash': self.file_hash
        }
    
    def to_hansken_trace(self):
        """Convierte el artefacto a formato compatible con Hansken"""
        trace_data = {
            'pgp.source_file': self.source_file,
            'pgp.artifact_type': self.artifact_type.value if isinstance(self.artifact_type, ArtifactType) else self.artifact_type,
            'pgp.fingerprint': self.fingerprint,
            'pgp.key_id': self.key_id,
            'pgp.long_key_id': self.long_key_id,
        }
        
        # Campos específicos por tipo
        if self.key_type:
            trace_data['pgp.key_type'] = self.key_type.value if isinstance(self.key_type, KeyType) else self.key_type
            trace_data['pgp.is_primary'] = self.is_primary
            
        if self.signature_keys:
            trace_data['pgp.signature_keys'] = self.signature_keys
            
        if self.encryption_keys:
            trace_data['pgp.encryption_keys'] = self.encryption_keys
            
        # Metadatos adicionales
        if self.user_id:
            trace_data['pgp.user_id'] = self.user_id
        if self.algorithm:
            trace_data['pgp.algorithm'] = self.algorithm
        if self.key_size:
            trace_data['pgp.key_size'] = self.key_size
        if self.forensic_significance:
            trace_data['pgp.forensic_significance'] = self.forensic_significance
            
        return trace_data
    
    def __str__(self):
        if self.artifact_type == ArtifactType.KEY:
            return f"PGPArtifact(fingerprint={self.fingerprint}, type={self.key_type.value if self.key_type else 'unknown'}, file={self.source_file})"
        else:
            return f"PGPArtifact({self.artifact_type.value}={self.fingerprint}, file={self.source_file})"
    
    def __repr__(self):
        return self.__str__()