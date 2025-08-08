from enum import Enum
from abc import ABC, abstractmethod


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


class PGPObject(ABC):
    """
    Clase base abstracta para todos los artefactos PGP
    
    IMPORTANTE - Generación de Fingerprint (RFC 4880 Section 12.2):
    
    El fingerprint se calcula como: SHA1(0x99 + packet_length + version + creation_time + algorithm + key_material)
    
    Componentes que SÍ afectan el fingerprint (si se modifican, el fingerprint cambia):
    - version: Versión del formato de clave (típicamente 4)
    - creation_time: Fecha de creación de la clave (timestamp de 4 bytes)
    - algorithm: Tipo de algoritmo criptográfico (RSA=1, DSA=17, ECDSA=19, etc.)
    - key_material: Material criptográfico público (módulo, exponente para RSA; p,q,g,y para DSA, etc.)
    
    Componentes que NO afectan el fingerprint (se pueden modificar sin cambiar el fingerprint):
    - user_ids: Nombres, emails, comentarios del usuario
    - expiration_date: Fecha de expiración de la clave
    - signatures: Firmas/certificaciones de otros usuarios
    - certifications: Certificaciones recibidas
    - trust_level: Nivel de confianza asignado
    - owner_trust: Confianza en el propietario
    - passphrase: Contraseña de protección de clave secreta
    - s2k_*: Parámetros de String-to-Key
    - cipher_algorithm: Algoritmo de cifrado de la clave privada
    - preferences: Algoritmos preferidos, políticas, etc.
    - subkeys: Las subclaves tienen sus propios fingerprints independientes
    
    Por tanto: El fingerprint identifica la clave matemática en sí, no sus metadatos.
    
    IMPORTANTE - Implicaciones Forenses de Posesión de Claves:
    
    COMPARACIÓN FORENSE:
    +---------------------------+------------------+-----------------+
    | Aspecto                   | SecretKey        | PublicKey       |
    +---------------------------+------------------+-----------------+
    | Implicación criminal      | Fuerte           | Débil           |
    | Capacidad de suplantación | SÍ               | NO              |
    | Acceso a comunicaciones   | SÍ (descifrar)   | NO              |
    | Valor como evidencia      | Alto             | Bajo            |
    | Tipo de actividad         | Activa/Maliciosa | Pasiva/Legítima |
    +---------------------------+------------------+-----------------+
    
    POSESIÓN DE SECRET KEY (Packet Tag 5):
    - Control activo de la identidad digital
    - Capacidad de suplantar criptográficamente a esa persona
    - Acceso a comunicaciones privadas dirigidas a esa identidad
    - Autoría verificable de documentos/comunicaciones firmadas
    - VALOR PROBATORIO: Alto - Evidencia de control/posesión de identidad
    - RESPONSABILIDAD: Acciones firmadas con esa clave son atribuibles
    
    POSESIÓN DE PUBLIC KEY (Packet Tag 6):
    - Conocimiento de la existencia de esa persona
    - Intención de comunicarse con esa identidad (red de contactos)
    - Solo puede verificar firmas y cifrar mensajes PARA esa persona
    - NO puede suplantar ni descifrar comunicaciones
    - VALOR PROBATORIO: Bajo - Solo evidencia de conocimiento/contacto
    - RESPONSABILIDAD: Limitada, no puede actuar como esa identidad
    
    CONCLUSIÓN INVESTIGATIVA:
    - SecretKey: "El sospechoso tenía la capacidad y los medios para cometer el delito"
    - PublicKey: "El sospechoso conocía a la víctima/tenía relación, pero sin capacidad directa"
    """
    
    def __init__(self, content):
        self.content = content  # Bytes del archivo PGP
        self.format = None  # PGPFormat enum
        self.packets_found = []  # List of PGPPacketType found
        self.primary_packet = None  # Main/first packet type
        self.metadata = {}  # Generic metadata
        
    @abstractmethod
    def get_type(self):
        """Retorna el tipo PGP específico de este objeto"""
        pass
    
    def to_dict(self):
        """Convierte el objeto base a diccionario"""
        return {
            'type': self.get_type().value,
            'format': self.format.value if self.format else None,
            'packets_found': [p.value for p in self.packets_found] if self.packets_found else [],
            'primary_packet': self.primary_packet.value if self.primary_packet else None,
            'file_size': len(self.content) if self.content else 0,
            'metadata': self.metadata
        }
    
    def __str__(self):
        return f"{self.__class__.__name__}(format={self.format}, packets={len(self.packets_found)})"