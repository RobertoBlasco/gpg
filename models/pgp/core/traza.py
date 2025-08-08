from datetime import datetime
from abc import ABC
from enum import Enum


class PGPFileType(Enum):
    """Tipos de archivos PGP según estructura estándar"""
    SECRET_KEY = "secret_key"     # Archivo con una clave secreta + subclaves
    PUBLIC_KEY = "public_key"     # Archivo con una clave pública + subclaves
    KEYRING = "keyring"           # Múltiples claves del mismo tipo
    MESSAGE = "message"           # Mensaje cifrado y/o firmado
    SIGNATURE = "signature"       # Firma independiente (detached)
    UNKNOWN = "unknown"           # Mixto, corrupto o irregular


class PGPSubType(Enum):
    """Subtipos específicos dentro de archivos PGP"""
    SEC = "sec"                   # Secret key principal
    SSB = "ssb"                   # Secret subkey (subclave secreta)
    PUB = "pub"                   # Public key principal  
    SUB = "sub"                   # Public subkey (subclave pública)


class Traza(ABC):
    """
    Clase base para todas las trazas de Hansken
    
    Representa la estructura mínima que toda traza debe tener para ser procesada por Hansken.
    Contiene los campos básicos de identificación y localización del artefacto.
    """
    
    def __init__(self, filepath, filename, fingerprint, file_type, subtype=None, pgp_properties=None):
        # Campos básicos para Hansken
        self.filepath = filepath       # Ruta completa del archivo
        self.filename = filename       # Solo el nombre del archivo
        self.fingerprint = fingerprint # Identificador principal PGP
        self.file_type = file_type     # PGPFileType enum - tipo de archivo
        self.subtype = subtype         # PGPSubType enum - subtipo específico
        
        # Propiedades específicas del artefacto PGP
        self.pgp_properties = pgp_properties or {}  # Diccionario con metadatos específicos
        
        # Metadatos forenses comunes
        self.discovery_time = datetime.now()
        self.extraction_method = "hansken-pgp-plugin"
        self.file_hash = None         # SHA256 del archivo (se calculará después)
        self.file_size = None         # Tamaño del archivo (se calculará después)
        self.file_mtime = None        # Última modificación (se calculará después)
    
    def to_hansken_trace(self):
        """
        Convierte la traza a formato compatible con Hansken
        
        Returns:
            dict: Diccionario con los campos base + propiedades específicas PGP
        """
        trace_data = {
            'trace.filepath': self.filepath,
            'trace.filename': self.filename,
            'pgp.fingerprint': self.fingerprint,
            'pgp.file_type': self.file_type.value if isinstance(self.file_type, PGPFileType) else self.file_type,
            'pgp.subtype': self.subtype.value if isinstance(self.subtype, PGPSubType) else self.subtype,
            'pgp.discovery_time': self.discovery_time.isoformat(),
            'pgp.extraction_method': self.extraction_method,
            'pgp.file_hash': self.file_hash,
            'pgp.file_size': self.file_size,
            'pgp.file_mtime': self.file_mtime.isoformat() if self.file_mtime else None
        }
        
        # Agregar propiedades específicas del artefacto PGP con prefijo pgp.
        for key, value in self.pgp_properties.items():
            pgp_key = f'pgp.{key}'
            if isinstance(value, datetime):
                trace_data[pgp_key] = value.isoformat()
            elif isinstance(value, list):
                trace_data[pgp_key] = value
            else:
                trace_data[pgp_key] = value
                
        return trace_data
    
    def to_dict(self):
        """
        Convierte la traza a diccionario para serialización
        
        Returns:
            dict: Representación completa de la traza incluyendo propiedades PGP
        """
        base_dict = {
            'filepath': self.filepath,
            'filename': self.filename,
            'fingerprint': self.fingerprint,
            'file_type': self.file_type.value if isinstance(self.file_type, PGPFileType) else self.file_type,
            'subtype': self.subtype.value if isinstance(self.subtype, PGPSubType) else self.subtype,
            'discovery_time': self.discovery_time.isoformat(),
            'extraction_method': self.extraction_method,
            'file_hash': self.file_hash,
            'file_size': self.file_size,
            'file_mtime': self.file_mtime.isoformat() if self.file_mtime else None,
            'pgp_properties': {}
        }
        
        # Serializar propiedades específicas PGP
        for key, value in self.pgp_properties.items():
            if isinstance(value, datetime):
                base_dict['pgp_properties'][key] = value.isoformat()
            else:
                base_dict['pgp_properties'][key] = value
                
        return base_dict
    
    def __str__(self):
        subtype_str = f":{self.subtype.value}" if self.subtype else ""
        return f"Traza({self.file_type.value}{subtype_str}, {self.fingerprint[:8]}..., {self.filename})"
    
    def __repr__(self):
        return self.__str__()