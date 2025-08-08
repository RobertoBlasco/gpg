"""
Binary PGP Parser - Parsing básico de packets binarios según RFC 4880
Para análisis forense de archivos .gpg, .pgp binarios
"""
import struct
import hashlib
from typing import Optional, Dict, List, Tuple
from ..core.types import PGPPacketType


class BinaryPGPParser:
    """Parser básico de PGP binario para análisis forense"""
    
    @staticmethod
    def extract_basic_info(content: bytes) -> Optional[Dict]:
        """
        Extrae información básica de un archivo PGP binario
        
        Returns:
            Dict con fingerprint, algorithm, key_size, creation_date si es posible
            None si no se puede parsear
        """
        if not content or len(content) < 10:
            return None
            
        try:
            packets = BinaryPGPParser._parse_packets(content)
            if not packets:
                return None
                
            # Buscar el primer packet de clave (tag 5, 6, 7, 14)
            key_packet = None
            for packet in packets:
                if packet['tag'] in [5, 6, 7, 14]:  # Secret/Public key packets
                    key_packet = packet
                    break
                    
            if not key_packet:
                return None
                
            # Extraer información de la clave
            return BinaryPGPParser._extract_key_info(key_packet)
            
        except Exception:
            # Si falla el parsing, generar fingerprint forense basado en hash
            return {
                'fingerprint': hashlib.sha1(content).hexdigest().upper(),
                'algorithm': 'BINARY_UNKNOWN',
                'key_size': None,
                'creation_date': None,
                'is_binary': True,
                'user_ids': []
            }
    
    @staticmethod
    def _parse_packets(content: bytes) -> List[Dict]:
        """Parsea packets del contenido binario"""
        packets = []
        offset = 0
        
        while offset < len(content):
            try:
                packet = BinaryPGPParser._parse_single_packet(content, offset)
                if not packet:
                    break
                    
                packets.append(packet)
                offset = packet['next_offset']
                
                # Límite de seguridad
                if len(packets) > 100:
                    break
                    
            except Exception:
                break
                
        return packets
    
    @staticmethod
    def _parse_single_packet(content: bytes, offset: int) -> Optional[Dict]:
        """Parsea un packet individual"""
        if offset >= len(content):
            return None
            
        first_byte = content[offset]
        
        # Verificar que es un packet header válido
        if (first_byte & 0x80) == 0:
            return None
            
        # Determinar formato (old vs new)
        if (first_byte & 0x40) == 0:
            # Old format: 10TTLLLL
            tag = (first_byte & 0x3C) >> 2
            length_type = first_byte & 0x03
            
            length_info = BinaryPGPParser._parse_old_length(content, offset + 1, length_type)
            if not length_info:
                return None
                
            packet_length, header_length = length_info
            total_header_length = 1 + header_length
            
        else:
            # New format: 11TTTTTT
            tag = first_byte & 0x3F
            
            length_info = BinaryPGPParser._parse_new_length(content, offset + 1)
            if not length_info:
                return None
                
            packet_length, length_bytes = length_info
            total_header_length = 1 + length_bytes
        
        # Extraer datos del packet
        data_start = offset + total_header_length
        data_end = data_start + packet_length
        
        if data_end > len(content):
            data_end = len(content)
            packet_length = data_end - data_start
            
        packet_data = content[data_start:data_end] if packet_length > 0 else b''
        
        return {
            'tag': tag,
            'length': packet_length,
            'data': packet_data,
            'offset': offset,
            'next_offset': data_end
        }
    
    @staticmethod
    def _parse_old_length(content: bytes, offset: int, length_type: int) -> Optional[Tuple[int, int]]:
        """Parsea longitud formato old"""
        if length_type == 0:  # 1 byte
            if offset >= len(content):
                return None
            return content[offset], 1
        elif length_type == 1:  # 2 bytes
            if offset + 1 >= len(content):
                return None
            return struct.unpack('>H', content[offset:offset+2])[0], 2
        elif length_type == 2:  # 4 bytes
            if offset + 3 >= len(content):
                return None
            return struct.unpack('>I', content[offset:offset+4])[0], 4
        else:  # indeterminate
            return len(content) - offset, 0
    
    @staticmethod
    def _parse_new_length(content: bytes, offset: int) -> Optional[Tuple[int, int]]:
        """Parsea longitud formato new"""
        if offset >= len(content):
            return None
            
        first_byte = content[offset]
        
        if first_byte < 192:
            return first_byte, 1
        elif first_byte < 224:
            if offset + 1 >= len(content):
                return None
            second_byte = content[offset + 1]
            length = ((first_byte - 192) << 8) + second_byte + 192
            return length, 2
        elif first_byte == 255:
            if offset + 4 >= len(content):
                return None
            length = struct.unpack('>I', content[offset+1:offset+5])[0]
            return length, 5
        else:
            # Partial body length
            return len(content) - offset - 1, 1
    
    @staticmethod
    def _extract_key_info(packet: Dict) -> Dict:
        """Extrae información de un packet de clave"""
        data = packet['data']
        if len(data) < 6:
            return None
            
        try:
            # Parsear header de clave pública (RFC 4880 Section 5.5.2)
            version = data[0]
            if version != 4:
                # Para versiones != 4, usar fingerprint forense
                fingerprint = hashlib.sha1(data).hexdigest().upper()
            else:
                # Versión 4: calcular fingerprint según RFC
                creation_time = struct.unpack('>I', data[1:5])[0]
                algorithm = data[5]
                
                # Construir packet para fingerprint (0x99 + length + packet data)
                packet_data = data
                fingerprint_data = struct.pack('>BH', 0x99, len(packet_data)) + packet_data
                fingerprint = hashlib.sha1(fingerprint_data).hexdigest().upper()
            
            # Determinar algoritmo
            if len(data) > 5:
                alg_byte = data[5]
                algorithm_names = {
                    1: 'RSA',
                    16: 'ELGAMAL',
                    17: 'DSA',
                    18: 'ECDH',
                    19: 'ECDSA',
                    22: 'EDDSA'
                }
                algorithm = algorithm_names.get(alg_byte, f'UNKNOWN_ALG_{alg_byte}')
            else:
                algorithm = 'BINARY_UNKNOWN'
            
            return {
                'fingerprint': fingerprint,
                'algorithm': algorithm,
                'key_size': BinaryPGPParser._estimate_key_size(data),
                'creation_date': struct.unpack('>I', data[1:5])[0] if len(data) >= 5 else None,
                'is_binary': True,
                'user_ids': []  # Requeriría parsear packets adicionales
            }
            
        except Exception:
            # Fallback: fingerprint forense
            return {
                'fingerprint': hashlib.sha1(data).hexdigest().upper(),
                'algorithm': 'BINARY_PARSE_ERROR',
                'key_size': None,
                'creation_date': None,
                'is_binary': True,
                'user_ids': []
            }
    
    @staticmethod
    def _estimate_key_size(key_data: bytes) -> Optional[int]:
        """Estima el tamaño de clave basado en los datos"""
        if len(key_data) < 100:
            return 1024
        elif len(key_data) < 200:
            return 2048
        elif len(key_data) < 400:
            return 4096
        else:
            return None  # Tamaño indeterminado
    
    @staticmethod
    def extract_user_ids(content: bytes) -> List[str]:
        """Extrae User IDs de packets tipo 13"""
        user_ids = []
        
        try:
            packets = BinaryPGPParser._parse_packets(content)
            for packet in packets:
                if packet['tag'] == 13:  # User ID packet
                    try:
                        user_id = packet['data'].decode('utf-8', errors='ignore').strip()
                        if user_id:
                            user_ids.append(user_id)
                    except Exception:
                        pass
        except Exception:
            pass
            
        return user_ids