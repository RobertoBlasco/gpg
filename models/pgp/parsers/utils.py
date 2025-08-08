"""
PGPUtils - Utilidades para identificación y análisis de artefactos PGP
Contiene toda la lógica de procesamiento sin modificar los objetos PGP
"""
from ..core.types import PGPFormat, PGPType, PGPPacketType
from ..objects.secret_key import PGPSecretKey
from ..objects.public_key import PGPPublicKey
from ..objects.keyring import PGPKeyRing
from ..objects.signature import PGPSignature
from ..objects.message import PGPMessage


class PGPUtils:
    """Utilidades estáticas para análisis de artefactos PGP"""
    
    # Headers PGP ASCII conocidos
    PGP_ASCII_HEADERS = [
        b"-----BEGIN PGP PUBLIC KEY BLOCK-----",
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----", 
        b"-----BEGIN PGP MESSAGE-----",
        b"-----BEGIN PGP SIGNATURE-----",
        b"-----BEGIN PGP SIGNED MESSAGE-----"
    ]
    
    @staticmethod
    def identify_and_create(content):
        """
        Identifica el tipo de contenido PGP y crea el objeto apropiado
        
        Args:
            content (bytes): Contenido del archivo PGP
            
        Returns:
            PGPObject: Instancia del tipo apropiado o None si no es PGP
        """
        if not content:
            return None
        
        # Detectar formato
        format_type = PGPUtils._detect_format(content)
        if not format_type:
            return None
        
        # Parsear packets si es binario
        packets = []
        if format_type == PGPFormat.BINARY:
            packets = PGPUtils._parse_binary_packets(content)
        
        # Determinar tipo conceptual
        pgp_type = PGPUtils._determine_type(content, format_type, packets)
        
        # Crear objeto apropiado
        pgp_object = PGPUtils._create_object_by_type(pgp_type, content)
        
        if pgp_object:
            # Establecer propiedades básicas
            pgp_object.format = format_type
            pgp_object.packets_found = packets
            if packets:
                pgp_object.primary_packet = packets[0]
        
        return pgp_object
    
    @staticmethod
    def _detect_format(content):
        """Detecta el formato PGP (ASCII o binario)"""
        # Buscar headers ASCII
        header_section = content[:1024]
        for pgp_header in PGPUtils.PGP_ASCII_HEADERS:
            if pgp_header in header_section:
                return PGPFormat.ASCII
        
        # Verificar formato binario
        if PGPUtils._is_binary_pgp(content):
            return PGPFormat.BINARY
        
        return None
    
    @staticmethod
    def _is_binary_pgp(content):
        """Verifica si el contenido es PGP binario válido - Validación estricta"""
        if not content or len(content) < 3:
            return False
            
        first_byte = content[0]
        
        # Debe ser un packet header válido
        if (first_byte & 0x80) == 0:
            return False
        
        # Old format: 10TTLLLL (bits 7-6 = 10)
        if (first_byte & 0xC0) == 0x80:
            packet_tag = (first_byte & 0x3C) >> 2
            length_type = first_byte & 0x03
            
            # Solo tags más comunes para evitar falsos positivos
            if packet_tag not in {1, 2, 5, 6}:
                return False
                
            if length_type == 0 and len(content) >= 2:
                return 20 <= content[1] <= 8192
            elif length_type == 1 and len(content) >= 3:
                length = (content[1] << 8) | content[2]
                return 20 <= length <= 8192
            elif length_type == 2 and len(content) >= 5:
                length = (content[1] << 24) | (content[2] << 16) | (content[3] << 8) | content[4]
                return 20 <= length <= 65536
            elif length_type == 3:
                # Indeterminate length - valid for streaming
                return True
            
        # New format: 11TTTTTT (bits 7-6 = 11)
        elif (first_byte & 0xC0) == 0xC0:
            packet_tag = first_byte & 0x3F
            
            # Solo tags más comunes para evitar falsos positivos
            if packet_tag not in {1, 2, 5, 6}:
                return False
                
            if len(content) >= 2:
                second_byte = content[1]
                if second_byte < 192:
                    return 20 <= second_byte <= 191
        
        return False
    
    @staticmethod
    def _parse_binary_packets(content):
        """Parsea packets binarios según RFC 4880"""
        packets = []
        offset = 0
        
        while offset < len(content):
            try:
                packet_info = PGPUtils._parse_packet_header(content, offset)
                if not packet_info:
                    break
                
                packet_tag, packet_length, header_length = packet_info
                packets.append(packet_tag)
                
                # Move to next packet
                offset += header_length + packet_length
                
                # Limit parsing to avoid infinite loops
                if len(packets) > 50:
                    break
                    
            except Exception:
                break
        
        return packets
    
    @staticmethod
    def _parse_packet_header(content, offset):
        """Parsea un header de packet individual"""
        if offset >= len(content):
            return None
        
        first_byte = content[offset]
        
        # Must be a valid packet header
        if (first_byte & 0x80) == 0:
            return None
        
        if (first_byte & 0x40) == 0:
            # Old format packet: 10TTLLLL
            packet_tag_bits = (first_byte & 0x3C) >> 2
            length_type = first_byte & 0x03
            
            packet_tag = PGPUtils._old_format_tag_to_packet_type(packet_tag_bits)
            if not packet_tag:
                return None
            
            length_info = PGPUtils._parse_old_format_length(content, offset, length_type)
            if not length_info:
                return None
            
            packet_length, header_length = length_info
            return packet_tag, packet_length, header_length
        else:
            # New format packet: 11TTTTTT
            packet_tag_bits = first_byte & 0x3F
            
            packet_tag = PGPUtils._new_format_tag_to_packet_type(packet_tag_bits)
            if not packet_tag:
                return None
            
            length_info = PGPUtils._parse_new_format_length(content, offset + 1)
            if not length_info:
                return None
            
            packet_length, length_bytes = length_info
            header_length = 1 + length_bytes
            
            return packet_tag, packet_length, header_length
    
    @staticmethod
    def _old_format_tag_to_packet_type(tag_bits):
        """Convierte tag bits de formato old a PGPPacketType"""
        old_format_map = {
            1: PGPPacketType.PUBLIC_KEY_ENCRYPTED_SESSION_KEY,
            2: PGPPacketType.SIGNATURE,
            3: PGPPacketType.SYMMETRIC_KEY_ENCRYPTED_SESSION_KEY,
            4: PGPPacketType.ONE_PASS_SIGNATURE,
            5: PGPPacketType.SECRET_KEY,
            6: PGPPacketType.PUBLIC_KEY,
            7: PGPPacketType.SECRET_SUBKEY,
            8: PGPPacketType.COMPRESSED_DATA,
            9: PGPPacketType.SYMMETRICALLY_ENCRYPTED_DATA,
            11: PGPPacketType.LITERAL_DATA,
            12: PGPPacketType.TRUST,
            13: PGPPacketType.USER_ID,
            14: PGPPacketType.PUBLIC_SUBKEY,
        }
        return old_format_map.get(tag_bits)
    
    @staticmethod
    def _new_format_tag_to_packet_type(tag_bits):
        """Convierte tag bits de formato new a PGPPacketType"""
        try:
            return PGPPacketType(tag_bits)
        except ValueError:
            return None
    
    @staticmethod
    def _parse_old_format_length(content, offset, length_type):
        """Parsea longitud de packet formato old"""
        if length_type == 0:  # 1-byte length
            if offset + 1 >= len(content):
                return None
            return content[offset + 1], 2
        elif length_type == 1:  # 2-byte length
            if offset + 2 >= len(content):
                return None
            length = (content[offset + 1] << 8) | content[offset + 2]
            return length, 3
        elif length_type == 2:  # 4-byte length
            if offset + 4 >= len(content):
                return None
            length = (content[offset + 1] << 24) | (content[offset + 2] << 16) | \
                    (content[offset + 3] << 8) | content[offset + 4]
            return length, 5
        else:  # indeterminate length
            remaining = len(content) - offset - 1
            return remaining, 1
    
    @staticmethod
    def _parse_new_format_length(content, offset):
        """Parsea longitud de packet formato new"""
        if offset >= len(content):
            return None
        
        first_length_byte = content[offset]
        
        if first_length_byte < 192:  # 1-byte length
            return first_length_byte, 1
        elif first_length_byte < 224:  # 2-byte length
            if offset + 1 >= len(content):
                return None
            length = ((first_length_byte - 192) << 8) + content[offset + 1] + 192
            return length, 2
        elif first_length_byte == 255:  # 5-byte length
            if offset + 4 >= len(content):
                return None
            length = (content[offset + 1] << 24) | (content[offset + 2] << 16) | \
                    (content[offset + 3] << 8) | content[offset + 4]
            return length, 5
        else:  # Partial body lengths
            remaining = len(content) - offset - 1
            return remaining, 1
    
    @staticmethod
    def _determine_type(content, format_type, packets):
        """Determina el tipo conceptual PGP"""
        if format_type == PGPFormat.ASCII:
            return PGPUtils._determine_ascii_type(content)
        elif format_type == PGPFormat.BINARY:
            return PGPUtils._determine_binary_type(packets)
        return PGPType.UNKNOWN
    
    @staticmethod
    def _determine_ascii_type(content):
        """Determina tipo PGP ASCII por header"""
        header_section = content[:1024]
        
        for pgp_header in PGPUtils.PGP_ASCII_HEADERS:
            if pgp_header in header_section:
                header_str = pgp_header.decode('ascii')
                
                if "PUBLIC KEY BLOCK" in header_str:
                    return PGPType.PUBLIC_KEY
                elif "PRIVATE KEY BLOCK" in header_str:
                    return PGPType.SECRET_KEY
                elif "MESSAGE" in header_str:
                    return PGPType.MESSAGE
                elif "SIGNATURE" in header_str:
                    return PGPType.SIGNATURE
                elif "SIGNED MESSAGE" in header_str:
                    return PGPType.MESSAGE
        
        return PGPType.UNKNOWN
    
    @staticmethod
    def _determine_binary_type(packets):
        """Determina tipo conceptual PGP binario basado en packets"""
        if not packets:
            return PGPType.UNKNOWN
        
        packet_set = set(packets)
        
        # SECRET_KEY: Contains packet 5
        if PGPPacketType.SECRET_KEY in packet_set:
            secret_key_count = sum(1 for p in packets if p == PGPPacketType.SECRET_KEY)
            if secret_key_count > 1:
                return PGPType.KEYRING
            return PGPType.SECRET_KEY
        
        # PUBLIC_KEY: Contains packet 6
        if PGPPacketType.PUBLIC_KEY in packet_set:
            public_key_count = sum(1 for p in packets if p == PGPPacketType.PUBLIC_KEY)
            if public_key_count > 1:
                return PGPType.KEYRING
            return PGPType.PUBLIC_KEY
        
        # SIGNED_MESSAGE: Typically 4 + 11 + 2 (ahora manejado como MESSAGE)
        if (PGPPacketType.ONE_PASS_SIGNATURE in packet_set and 
            PGPPacketType.LITERAL_DATA in packet_set and
            PGPPacketType.SIGNATURE in packet_set):
            return PGPType.MESSAGE
        
        # MESSAGE: Various combinations
        if (PGPPacketType.PUBLIC_KEY_ENCRYPTED_SESSION_KEY in packet_set or
            PGPPacketType.SYMMETRIC_KEY_ENCRYPTED_SESSION_KEY in packet_set or
            PGPPacketType.SYMMETRICALLY_ENCRYPTED_DATA in packet_set):
            return PGPType.MESSAGE
        
        # SIGNATURE: Standalone
        if packets[0] == PGPPacketType.SIGNATURE and len(packet_set) == 1:
            return PGPType.SIGNATURE
        
        # KEYRING: Multiple keys
        key_packets = [PGPPacketType.SECRET_KEY, PGPPacketType.PUBLIC_KEY, 
                      PGPPacketType.SECRET_SUBKEY, PGPPacketType.PUBLIC_SUBKEY]
        key_count = sum(1 for p in packets if p in key_packets)
        if key_count > 1:
            return PGPType.KEYRING
        
        return PGPType.UNKNOWN
    
    @staticmethod
    def _create_object_by_type(pgp_type, content):
        """Crea el objeto PGP apropiado según el tipo"""
        type_to_class = {
            PGPType.SECRET_KEY: PGPSecretKey,
            PGPType.PUBLIC_KEY: PGPPublicKey,
            PGPType.KEYRING: PGPKeyRing,
            PGPType.SIGNATURE: PGPSignature,
            PGPType.MESSAGE: PGPMessage
        }
        
        pgp_class = type_to_class.get(pgp_type)
        if pgp_class:
            return pgp_class(content)
        
        return None