"""
Capa de Negocio - Scanner Forense PGP
Responsabilidades:
- Escaneo de archivos
- Extracción de artefactos PGP
- Análisis forense
- Estadísticas de negocio
"""
import os
import hashlib
from pathlib import Path
from datetime import datetime
from collections import defaultdict

from models.forensics import PGPArtifactExtractor
from .crypto.pgp_decryptor import PGPDecryptor


class ForensicPGPScanner:
    """Scanner de artefactos PGP - Solo lógica de negocio"""
    
    def __init__(self, config=None):
        self.config = config or {}
        self.pgp_extractor = PGPArtifactExtractor()
        
        # Inicializar decryptor si hay archivo de passphrases
        passphrase_file = self.config.get('passphrase_file')
        self.decryptor = PGPDecryptor(passphrase_file) if passphrase_file else None
        
        self.reset_statistics()
    
    def reset_statistics(self):
        """Resetea estadísticas del scanner"""
        self.statistics = {
            'files_processed': 0,
            'pgp_artifacts': 0,
            'pgp_traces': 0,
            'current_file': '',
            'start_time': None,
            'errors': 0,
            'by_significance': defaultdict(int),
            'by_file_type': defaultdict(int),
            'by_algorithm': defaultdict(int)
        }
        self.pgp_findings = []
        self.running = False
    
    def start_scan(self, directory):
        """Inicia el escaneo de un directorio"""
        self.reset_statistics()
        self.running = True
        self.statistics['start_time'] = datetime.now()
        
        for root, dirs, files in os.walk(directory):
            if not self.running:
                break
                
            root_path = Path(root)
            for filename in files:
                if not self.running:
                    break
                    
                file_path = root_path / filename
                self.analyze_file(file_path)
        
        self.running = False
        return self.get_scan_results()
    
    def stop_scan(self):
        """Detiene el escaneo"""
        self.running = False
    
    def analyze_file(self, file_path):
        """Analiza un archivo individual"""
        try:
            # Actualizar archivo actual
            self.statistics['current_file'] = str(file_path)
            
            # Verificar tamaño
            if os.path.getsize(file_path) == 0:
                self.statistics['files_processed'] += 1
                return []
            
            # Filtro rápido
            if not self._is_pgp_candidate(file_path):
                self.statistics['files_processed'] += 1
                return []
            
            # Extraer trazas con el extractor forense
            with open(file_path, 'rb') as f:
                content = f.read()
            
            traces = self.pgp_extractor.extract_from_file(str(file_path), content)
            
            if traces:
                # Intentar descifrado si hay decryptor disponible
                if self.decryptor and self.decryptor.has_passphrases():
                    self._attempt_decryption(file_path, traces)
                
                findings = self._process_traces(file_path, traces, len(content))
                self.pgp_findings.extend(findings)
                
                self.statistics['pgp_artifacts'] += 1
                self.statistics['pgp_traces'] += len(traces)
                
                self.statistics['files_processed'] += 1
                return findings
            
            self.statistics['files_processed'] += 1
            return []
            
        except Exception as e:
            self.statistics['errors'] += 1
            self.statistics['files_processed'] += 1
            return []
    
    def _is_pgp_candidate(self, file_path):
        """Filtro rápido para candidatos PGP"""
        try:
            with open(file_path, 'rb') as f:
                header_bytes = f.read(64)
            
            if len(header_bytes) < 1:
                return False
            
            # ASCII headers
            ascii_markers = [
                b"-----BEGIN PGP PUBLIC KEY BLOCK-----",
                b"-----BEGIN PGP PRIVATE KEY BLOCK-----", 
                b"-----BEGIN PGP MESSAGE-----",
                b"-----BEGIN PGP SIGNATURE-----",
                b"-----BEGIN PGP SIGNED MESSAGE-----"
            ]
            
            for marker in ascii_markers:
                if marker in header_bytes:
                    return True
            
            # Validación binaria
            if len(header_bytes) >= 3 and (header_bytes[0] & 0x80) != 0:
                return self._validate_pgp_binary_strict(header_bytes)
            
            return False
            
        except Exception:
            return False
    
    def _validate_pgp_binary_strict(self, header_bytes):
        """Validación binaria ultra estricta"""
        if len(header_bytes) < 3:
            return False
            
        first_byte = header_bytes[0]
        
        # Old format: 10TTLLLL (bits 7-6 = 10)
        if (first_byte & 0xC0) == 0x80:
            packet_tag = (first_byte & 0x3C) >> 2
            length_type = first_byte & 0x03
            
            if packet_tag not in {1, 2, 5, 6}:
                return False
                
            if length_type == 0 and len(header_bytes) >= 2:
                return 20 <= header_bytes[1] <= 8192
            elif length_type == 1 and len(header_bytes) >= 3:
                length = (header_bytes[1] << 8) | header_bytes[2]
                return 20 <= length <= 8192
            elif length_type == 2 and len(header_bytes) >= 5:
                length = (header_bytes[1] << 24) | (header_bytes[2] << 16) | (header_bytes[3] << 8) | header_bytes[4]
                return 20 <= length <= 65536
            elif length_type == 3:
                return True
            
        # New format: 11TTTTTT (bits 7-6 = 11)
        elif (first_byte & 0xC0) == 0xC0:
            packet_tag = first_byte & 0x3F
            
            if packet_tag not in {1, 2, 5, 6}:
                return False
                
            if len(header_bytes) >= 2:
                second_byte = header_bytes[1]
                if second_byte < 192:
                    return 20 <= second_byte <= 191
        
        return False
    
    def _attempt_decryption(self, file_path, traces):
        """Intenta descifrado de artefactos según su tipo"""
        if not self.decryptor:
            return
        
        from models.pgp.core.traza import PGPFileType
        
        for trace in traces:
            file_type = trace.file_type
            
            try:
                result = None
                
                if file_type == PGPFileType.SECRET_KEY:
                    result = self.decryptor.try_decrypt_secret_key(str(file_path))
                elif file_type == PGPFileType.KEYRING:
                    result = self.decryptor.try_decrypt_keyring(str(file_path))
                elif file_type == PGPFileType.MESSAGE:
                    result = self.decryptor.try_decrypt_message(str(file_path))
                
                # Añadir información de descifrado a la traza
                if result:
                    trace.pgp_properties['decryption_attempted'] = True
                    trace.pgp_properties['decryption_success'] = result.success
                    
                    if result.success:
                        trace.pgp_properties['used_passphrase'] = result.passphrase_used
                        trace.pgp_properties['has_passphrase'] = True
                    else:
                        trace.pgp_properties['decryption_error'] = result.error
                        
            except Exception as e:
                # En caso de error, marcar como intento fallido
                trace.pgp_properties['decryption_attempted'] = True
                trace.pgp_properties['decryption_success'] = False
                trace.pgp_properties['decryption_error'] = str(e)
    
    def _process_traces(self, file_path, traces, file_size):
        """Procesa trazas forenses y genera findings"""
        findings = []
        
        for trace in traces:
            finding = {
                'timestamp': datetime.now(),
                'file_path': str(file_path),
                'file_name': file_path.name,
                'file_size': file_size,
                'file_type': trace.file_type.value,
                'subtype': trace.subtype.value if trace.subtype else None,
                'type_display': f"{trace.file_type.value}:{trace.subtype.value}" if trace.subtype else trace.file_type.value,
                'fingerprint': trace.fingerprint,
                'fingerprint_short': trace.fingerprint[:16] + '...' if trace.fingerprint else 'N/A',
                'properties_count': len(trace.pgp_properties),
                'properties': trace.pgp_properties,
                'significance': self._calculate_significance(trace),
                'trace_object': trace
            }
            
            findings.append(finding)
            
            # Actualizar estadísticas
            self.statistics['by_significance'][finding['significance']] += 1
            self.statistics['by_file_type'][finding['file_type']] += 1
            
            # Estadísticas por algoritmo si disponible
            algorithm = trace.pgp_properties.get('algorithm')
            if algorithm:
                self.statistics['by_algorithm'][algorithm] += 1
        
        return findings
    
    def _calculate_significance(self, trace):
        """Calcula significancia forense de una traza"""
        from models.pgp.core.traza import PGPFileType, PGPSubType
        
        file_type = trace.file_type
        subtype = trace.subtype
        
        # Significancia base por tipo de archivo
        base_significance = {
            PGPFileType.SECRET_KEY: 'CRÍTICA',
            PGPFileType.KEYRING: 'ALTA', 
            PGPFileType.MESSAGE: 'ALTA',
            PGPFileType.SIGNATURE: 'MEDIA',
            PGPFileType.PUBLIC_KEY: 'BAJA',
            PGPFileType.UNKNOWN: 'BAJA'
        }
        
        significance = base_significance.get(file_type, 'BAJA')
        
        # Ajustes por subtipo
        if subtype == PGPSubType.SEC:  # Secret key principal
            significance = 'CRÍTICA'
        elif subtype == PGPSubType.SSB:  # Secret subkey 
            significance = 'ALTA'
        
        # Ajustes por propiedades específicas
        props = trace.pgp_properties
        if props.get('has_passphrase'):
            significance = 'CRÍTICA'  # Acceso completo a la clave
        elif props.get('is_protected') == False and file_type == PGPFileType.SECRET_KEY:
            significance = 'CRÍTICA'  # Clave secreta sin proteger
        
        return significance
    
    def get_scan_results(self):
        """Obtiene resultados completos del escaneo"""
        end_time = datetime.now()
        elapsed = (end_time - self.statistics['start_time']).total_seconds() if self.statistics['start_time'] else 0
        
        return {
            'statistics': dict(self.statistics),
            'elapsed_time': elapsed,
            'findings': self.pgp_findings.copy(),
            'summary': {
                'total_files': self.statistics['files_processed'],
                'pgp_artifacts': self.statistics['pgp_artifacts'],
                'pgp_traces': self.statistics['pgp_traces'],
                'errors': self.statistics['errors'],
                'files_per_second': self.statistics['files_processed'] / elapsed if elapsed > 0 else 0,
                'significance_breakdown': dict(self.statistics['by_significance']),
                'file_type_breakdown': dict(self.statistics['by_file_type']),
                'algorithm_breakdown': dict(self.statistics['by_algorithm'])
            }
        }
    
    def get_current_status(self):
        """Obtiene estado actual del escaneo (para UI en tiempo real)"""
        elapsed = 0
        if self.statistics['start_time']:
            elapsed = (datetime.now() - self.statistics['start_time']).total_seconds()
        
        return {
            'running': self.running,
            'current_file': self.statistics['current_file'],
            'files_processed': self.statistics['files_processed'],
            'pgp_artifacts': self.statistics['pgp_artifacts'],
            'pgp_traces': self.statistics['pgp_traces'],
            'errors': self.statistics['errors'],
            'elapsed_time': elapsed,
            'files_per_second': self.statistics['files_processed'] / elapsed if elapsed > 0 else 0,
            'recent_findings': self.pgp_findings[-10:] if self.pgp_findings else [],
            'significance_counts': dict(self.statistics['by_significance'])
        }