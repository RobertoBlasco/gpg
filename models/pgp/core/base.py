from abc import ABC, abstractmethod
from .types import PGPType, PGPFormat


class PGPObject(ABC):
    """
    Clase base abstracta para todos los artefactos PGP
    
    IMPORTANTE - Generación de Fingerprint (RFC 4880 Section 12.2):
    
    El fingerprint se calcula como: SHA1(0x99 + packet_length + version + creation_time + algorithm + key_material)
    
    Componentes que SÍ afectan el fingerprint (si se modifican, el fingerprint cambia):
    - version: Versión del formato de clave (típicamente 4)
    - creation_time: Timestamp de creación de la clave (4 bytes)
    - algorithm: Algoritmo de la clave (1 byte) - RSA=1, DSA=17, ECDSA=19, etc.
    - key_material: Material público de la clave (variable)
        * RSA: modulus (n) + exponent (e)
        * DSA: prime (p) + group_order (q) + generator (g) + public_value (y)
        * ECDSA: curve_oid + public_point
    
    Componentes que NO afectan el fingerprint (son metadatos independientes):
    - user_ids: Identidades asociadas (nombre, email, comentario)
    - signatures: Firmas de otros sobre esta clave  
    - preferences: Algoritmos preferidos del usuario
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
    - Conocimiento de una identidad digital
    - Capacidad de verificar firmas de esa identidad
    - Capacidad de cifrar datos para esa identidad
    - VALOR PROBATORIO: Bajo - Solo indica conocimiento/relación
    - RESPONSABILIDAD: No implica capacidad de suplantación
    
    CONCLUSIÓN FORENSE:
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