"""
PGPArtifactExtractor - Extractor especializado para trazas PGP
"""
import os
import hashlib
from datetime import datetime
from pathlib import Path
from ..core.significance import ForensicSignificance
from ...pgp import (
    PGPUtils, PGPSecretKey, PGPPublicKey, PGPKeyRing, PGPMessage, PGPSignature,
    Traza, PGPFileType, PGPSubType
)


class PGPArtifactExtractor:
    """
    Extractor especializado para trazas PGP forenses
    
    Responsable de:
    - Analizar objetos PGP y generar trazas individuales
    - Clasificar archivos según estándares PGP (secret_key, keyring, unknown, etc.)
    - Generar múltiples trazas por archivo según el contenido
    - Asignar significancia forense a cada traza
    """
    
    def __init__(self):
        self.significance_evaluator = ForensicSignificance()
    
    def extract_from_file(self, file_path, content):
        """
        Extrae todas las trazas PGP de un archivo
        
        Args:
            file_path (str): Ruta del archivo analizado
            content (bytes): Contenido del archivo
            
        Returns:
            list[Traza]: Lista de trazas encontradas
        """
        traces = []
        filename = Path(file_path).name
        
        # Intentar extraer múltiples objetos PGP (para casos mixtos)
        pgp_objects = self._extract_all_pgp_objects(content)
        if not pgp_objects:
            return traces
        
        # Determinar tipo de archivo basado en el contenido
        file_type = self._determine_file_type(pgp_objects)
        
        # Generar trazas según el tipo de archivo
        for pgp_obj in pgp_objects:
            if isinstance(pgp_obj, PGPSecretKey):
                traces.extend(self._extract_secret_key_traces(file_path, filename, file_type, pgp_obj))
            elif isinstance(pgp_obj, PGPPublicKey):
                traces.extend(self._extract_public_key_traces(file_path, filename, file_type, pgp_obj))
            elif isinstance(pgp_obj, PGPMessage):
                traces.extend(self._extract_message_traces(file_path, filename, pgp_obj))
            elif isinstance(pgp_obj, PGPSignature):
                traces.extend(self._extract_signature_traces(file_path, filename, pgp_obj))
            elif isinstance(pgp_obj, PGPKeyRing):
                traces.extend(self._extract_keyring_traces(file_path, filename, pgp_obj))
        
        # Enriquecer trazas con metadatos forenses
        for trace in traces:
            self._enrich_trace(trace, file_path, content)
        
        return traces
    
    def _extract_all_pgp_objects(self, content):
        """Extrae todos los objetos PGP de un archivo (maneja casos mixtos)"""
        # Por ahora usamos el método simple, pero se puede extender para casos mixtos
        pgp_obj = PGPUtils.identify_and_create(content)
        return [pgp_obj] if pgp_obj else []
    
    def _determine_file_type(self, pgp_objects):
        """Determina el tipo de archivo basado en el contenido"""
        if not pgp_objects:
            return PGPFileType.UNKNOWN
        
        has_secret = any(isinstance(obj, PGPSecretKey) for obj in pgp_objects)
        has_public = any(isinstance(obj, PGPPublicKey) for obj in pgp_objects)
        has_message = any(isinstance(obj, PGPMessage) for obj in pgp_objects)
        has_signature = any(isinstance(obj, PGPSignature) for obj in pgp_objects)
        has_keyring = any(isinstance(obj, PGPKeyRing) for obj in pgp_objects)
        
        # Casos mixtos -> unknown
        if has_secret and has_public:
            return PGPFileType.UNKNOWN
        
        # Casos estándar
        if has_keyring:
            return PGPFileType.KEYRING
        elif has_message:
            return PGPFileType.MESSAGE
        elif has_signature:
            return PGPFileType.SIGNATURE
        elif has_secret:
            return PGPFileType.SECRET_KEY if len(pgp_objects) == 1 else PGPFileType.KEYRING
        elif has_public:
            return PGPFileType.PUBLIC_KEY if len(pgp_objects) == 1 else PGPFileType.KEYRING
        else:
            return PGPFileType.UNKNOWN
    
    def _extract_secret_key_traces(self, file_path, filename, file_type, secret_key):
        """Extrae trazas de una clave secreta"""
        traces = []
        
        # Traza de clave principal
        if secret_key.fingerprint:
            properties = self._build_key_properties(secret_key, is_primary=True)
            trace = Traza(
                filepath=file_path,
                filename=filename,
                fingerprint=secret_key.fingerprint,
                file_type=file_type,
                subtype=PGPSubType.SEC,
                pgp_properties=properties
            )
            traces.append(trace)
        
        # Trazas de subclaves
        for subkey in getattr(secret_key, 'subkeys', []):
            subkey_fingerprint = getattr(subkey, 'fingerprint', None)
            if subkey_fingerprint:
                is_secret_subkey = getattr(subkey, 'is_secret', True)
                subtype = PGPSubType.SSB if is_secret_subkey else PGPSubType.SUB
                
                properties = self._build_key_properties(subkey, is_primary=False, parent_fp=secret_key.fingerprint)
                trace = Traza(
                    filepath=file_path,
                    filename=filename,
                    fingerprint=subkey_fingerprint,
                    file_type=file_type,
                    subtype=subtype,
                    pgp_properties=properties
                )
                traces.append(trace)
        
        return traces
    
    def _extract_public_key_traces(self, file_path, filename, file_type, public_key):
        """Extrae trazas de una clave pública"""
        traces = []
        
        # Traza de clave principal
        if public_key.fingerprint:
            properties = self._build_key_properties(public_key, is_primary=True)
            trace = Traza(
                filepath=file_path,
                filename=filename,
                fingerprint=public_key.fingerprint,
                file_type=file_type,
                subtype=PGPSubType.PUB,
                pgp_properties=properties
            )
            traces.append(trace)
        
        # Trazas de subclaves
        for subkey in getattr(public_key, 'subkeys', []):
            subkey_fingerprint = getattr(subkey, 'fingerprint', None)
            if subkey_fingerprint:
                properties = self._build_key_properties(subkey, is_primary=False, parent_fp=public_key.fingerprint)
                trace = Traza(
                    filepath=file_path,
                    filename=filename,
                    fingerprint=subkey_fingerprint,
                    file_type=file_type,
                    subtype=PGPSubType.SUB,
                    pgp_properties=properties
                )
                traces.append(trace)
        
        return traces
    
    def _extract_message_traces(self, file_path, filename, message):
        """Extrae trazas de un mensaje PGP (cifrado/firmado)"""
        traces = []
        
        # Trazas por claves de cifrado (una traza por cada clave)
        encryption_fingerprints = getattr(message, 'recipient_fingerprints', [])
        for fingerprint in encryption_fingerprints:
            if fingerprint:
                properties = self._build_message_properties(message, 'encryption')
                trace = Traza(
                    filepath=file_path,
                    filename=filename,
                    fingerprint=fingerprint,
                    file_type=PGPFileType.MESSAGE,
                    subtype=None,
                    pgp_properties=properties
                )
                traces.append(trace)
        
        # Trazas por claves de firma (una traza por cada clave)
        signature_fingerprints = getattr(message, 'signature_fingerprints', [])
        for fingerprint in signature_fingerprints:
            if fingerprint:
                properties = self._build_message_properties(message, 'signature')
                trace = Traza(
                    filepath=file_path,
                    filename=filename,
                    fingerprint=fingerprint,
                    file_type=PGPFileType.MESSAGE,
                    subtype=None,
                    pgp_properties=properties
                )
                traces.append(trace)
        
        return traces
    
    def _extract_signature_traces(self, file_path, filename, signature):
        """Extrae trazas de una firma PGP"""
        traces = []
        
        signer_fingerprint = getattr(signature, 'signer_fingerprint', None)
        if signer_fingerprint:
            properties = self._build_signature_properties(signature)
            trace = Traza(
                filepath=file_path,
                filename=filename,
                fingerprint=signer_fingerprint,
                file_type=PGPFileType.SIGNATURE,
                subtype=None,
                pgp_properties=properties
            )
            traces.append(trace)
        
        return traces
    
    def _extract_keyring_traces(self, file_path, filename, keyring):
        """Extrae trazas de un keyring PGP"""
        traces = []
        
        # Para keyrings, crear una traza usando el ID forense del keyring
        keyring_id = getattr(keyring, 'keyring_id', None)
        if keyring_id:
            properties = self._build_keyring_properties(keyring)
            
            # Determinar subtipo basado en el contenido
            if getattr(keyring, 'has_secret_keys', False) and getattr(keyring, 'has_public_keys', False):
                subtype = None  # Mixed keyring
            elif getattr(keyring, 'has_secret_keys', False):
                subtype = PGPSubType.SEC
            elif getattr(keyring, 'has_public_keys', False):
                subtype = PGPSubType.PUB
            else:
                subtype = None
            
            trace = Traza(
                filepath=file_path,
                filename=filename,
                fingerprint=keyring_id,  # Use keyring ID as forensic fingerprint
                file_type=PGPFileType.KEYRING,
                subtype=subtype,
                pgp_properties=properties
            )
            traces.append(trace)
        
        return traces
    
    def _build_keyring_properties(self, keyring):
        """Construye propiedades específicas para keyrings"""
        properties = {
            'total_keys': getattr(keyring, 'total_keys', 0),
            'secret_key_count': getattr(keyring, 'secret_key_count', 0),
            'public_key_count': getattr(keyring, 'public_key_count', 0),
            'subkey_count': getattr(keyring, 'subkey_count', 0),
            'has_secret_keys': getattr(keyring, 'has_secret_keys', False),
            'has_public_keys': getattr(keyring, 'has_public_keys', False),
            'is_mixed_keyring': getattr(keyring, 'is_mixed_keyring', False),
            'user_count': getattr(keyring, 'user_count', 0),
            'unique_user_ids': getattr(keyring, 'unique_user_ids', []),
            'algorithms_used': getattr(keyring, 'algorithms_used', {}),
            'key_sizes': getattr(keyring, 'key_sizes', {}),
            'usable_keys': getattr(keyring, 'usable_keys', 0),
            'revoked_keys': getattr(keyring, 'revoked_keys', 0),
            'expired_keys': getattr(keyring, 'expired_keys', 0),
            'oldest_key_date': getattr(keyring, 'oldest_key_date', None),
            'newest_key_date': getattr(keyring, 'newest_key_date', None)
        }
        
        return properties
    
    def _build_key_properties(self, key_obj, is_primary=True, parent_fp=None):
        """Construye propiedades específicas para claves"""
        properties = {
            'key_id': getattr(key_obj, 'key_id', None),
            'long_key_id': getattr(key_obj, 'long_key_id', None),
            'algorithm': getattr(key_obj, 'algorithm', None),
            'key_size': getattr(key_obj, 'key_size', None),
            'curve_name': getattr(key_obj, 'curve_name', None),
            'is_primary': is_primary,
            'parent_fingerprint': parent_fp,
            'creation_date': getattr(key_obj, 'creation_date', None),
            'expiration_date': getattr(key_obj, 'expiration_date', None),
            'is_revoked': getattr(key_obj, 'is_revoked', False),
            'is_expired': getattr(key_obj, 'is_expired', False),
            'is_valid': getattr(key_obj, 'is_valid', True)
        }
        
        # Capacidades
        properties.update({
            'can_sign': getattr(key_obj, 'can_sign', False),
            'can_certify': getattr(key_obj, 'can_certify', False),
            'can_encrypt': getattr(key_obj, 'can_encrypt', False),
            'can_authenticate': getattr(key_obj, 'can_authenticate', False)
        })
        
        # Construir lista de capacidades
        capabilities = []
        if properties['can_sign']: capabilities.append('S')
        if properties['can_certify']: capabilities.append('C')
        if properties['can_encrypt']: capabilities.append('E')
        if properties['can_authenticate']: capabilities.append('A')
        properties['capabilities'] = capabilities
        
        # User ID (solo para claves principales)
        if is_primary:
            properties['user_id'] = getattr(key_obj, 'primary_user_id', None)
        
        return properties
    
    def _build_message_properties(self, message_obj, context='encryption'):
        """Construye propiedades específicas para mensajes"""
        properties = {
            'recipient_fingerprints': getattr(message_obj, 'recipient_fingerprints', []),
            'signature_fingerprints': getattr(message_obj, 'signature_fingerprints', []),
            'cipher_algorithm': getattr(message_obj, 'cipher_algorithm', None),
            'hash_algorithm': getattr(message_obj, 'hash_algorithm', None),
            'is_encrypted': len(getattr(message_obj, 'recipient_fingerprints', [])) > 0,
            'is_signed': len(getattr(message_obj, 'signature_fingerprints', [])) > 0,
            'context': context  # 'encryption' o 'signature'
        }
        return properties
    
    def _build_signature_properties(self, signature_obj):
        """Construye propiedades específicas para firmas"""
        properties = {
            'signer_fingerprint': getattr(signature_obj, 'signer_fingerprint', None),
            'signature_date': getattr(signature_obj, 'signature_date', None),
            'hash_algorithm': getattr(signature_obj, 'hash_algorithm', None),
            'signature_type': getattr(signature_obj, 'signature_type', None)
        }
        return properties
    
    def _enrich_trace(self, trace, file_path, content):
        """Enriquece una traza con metadatos forenses adicionales"""
        try:
            # Metadatos del archivo
            stat = os.stat(file_path)
            trace.file_size = stat.st_size
            trace.file_mtime = datetime.fromtimestamp(stat.st_mtime)
            
            # Hash del archivo
            trace.file_hash = hashlib.sha256(content).hexdigest()
            
            # Significancia forense (basada en subtype)
            trace.pgp_properties['forensic_significance'] = self._get_forensic_significance(trace)
            
        except Exception:
            # En caso de error, continuar sin metadatos adicionales
            pass
    
    def _get_forensic_significance(self, trace):
        """Determina la significancia forense de una traza"""
        if trace.subtype == PGPSubType.SEC:
            return 'CRÍTICA'  # Clave secreta principal
        elif trace.subtype == PGPSubType.SSB:
            return 'ALTA'     # Subclave secreta
        elif trace.file_type == PGPFileType.MESSAGE:
            return 'ALTA'     # Mensaje cifrado/firmado
        elif trace.file_type == PGPFileType.SIGNATURE:
            return 'ALTA'     # Firma independiente
        elif trace.subtype == PGPSubType.PUB:
            return 'MEDIA'    # Clave pública principal
        elif trace.subtype == PGPSubType.SUB:
            return 'BAJA'     # Subclave pública
        else:
            return 'BAJA'     # Caso por defecto
    
    def extract_and_save_json(self, file_path, content, output_file=None):
        """
        Extrae trazas y las guarda en formato JSON Lines
        
        Args:
            file_path (str): Ruta del archivo analizado
            content (bytes): Contenido del archivo
            output_file (str): Archivo de salida (opcional)
            
        Returns:
            list[dict]: Lista de trazas en formato dict
        """
        traces = self.extract_from_file(file_path, content)
        trace_dicts = [trace.to_dict() for trace in traces]
        
        if output_file:
            import json
            with open(output_file, 'a') as f:
                for trace_dict in trace_dicts:
                    f.write(json.dumps(trace_dict, default=str) + '\n')
        
        return trace_dicts