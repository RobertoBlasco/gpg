"""
PGP Decryptor - Lógica de descifrado con passphrases
Responsabilidades:
- Cargar passphrases desde archivo
- Intentar descifrado de claves secretas, keyrings y mensajes cifrados
- Reportar éxito/fallo de descifrado
"""
import logging
from pathlib import Path
from typing import List, Dict, Optional, Tuple
import subprocess
import tempfile
import os

logger = logging.getLogger(__name__)


class PGPDecryptionResult:
    """Resultado de intento de descifrado"""
    
    def __init__(self, success: bool, passphrase_used: str = None, error: str = None):
        self.success = success
        self.passphrase_used = passphrase_used
        self.error = error
    
    def to_dict(self) -> dict:
        return {
            'success': self.success,
            'passphrase_used': self.passphrase_used,
            'error': self.error
        }


class PGPDecryptor:
    """Manejador de descifrado PGP con passphrases"""
    
    def __init__(self, passphrase_file: str = None):
        self.passphrase_file = passphrase_file
        self.passphrases = []
        self._load_passphrases()
    
    def _load_passphrases(self):
        """Carga passphrases desde archivo"""
        if not self.passphrase_file:
            return
        
        try:
            with open(self.passphrase_file, 'r', encoding='utf-8') as f:
                # Cargar líneas, eliminar espacios y filtrar vacías
                self.passphrases = [
                    line.strip() 
                    for line in f.readlines() 
                    if line.strip()
                ]
            
            logger.info(f"Cargadas {len(self.passphrases)} passphrases desde {self.passphrase_file}")
            
        except Exception as e:
            logger.error(f"Error cargando passphrases: {e}")
            self.passphrases = []
    
    def has_passphrases(self) -> bool:
        """Verifica si hay passphrases disponibles"""
        return len(self.passphrases) > 0
    
    def try_decrypt_secret_key(self, file_path: str) -> PGPDecryptionResult:
        """Intenta descifrar una clave secreta"""
        if not self.has_passphrases():
            return PGPDecryptionResult(False, error="No passphrases available")
        
        # Para claves secretas, intentamos importar con cada passphrase
        for passphrase in self.passphrases:
            if self._try_import_secret_key(file_path, passphrase):
                return PGPDecryptionResult(True, passphrase_used=passphrase)
        
        return PGPDecryptionResult(False, error="No valid passphrase found")
    
    def try_decrypt_keyring(self, file_path: str) -> PGPDecryptionResult:
        """Intenta descifrar un keyring"""
        if not self.has_passphrases():
            return PGPDecryptionResult(False, error="No passphrases available")
        
        # Para keyrings, intentamos descifrar cada clave secreta
        for passphrase in self.passphrases:
            if self._try_decrypt_keyring_file(file_path, passphrase):
                return PGPDecryptionResult(True, passphrase_used=passphrase)
        
        return PGPDecryptionResult(False, error="No valid passphrase found")
    
    def try_decrypt_message(self, file_path: str) -> PGPDecryptionResult:
        """Intenta descifrar un mensaje cifrado"""
        if not self.has_passphrases():
            return PGPDecryptionResult(False, error="No passphrases available")
        
        # Para mensajes cifrados, intentamos descifrar directamente
        for passphrase in self.passphrases:
            if self._try_decrypt_message_file(file_path, passphrase):
                return PGPDecryptionResult(True, passphrase_used=passphrase)
        
        return PGPDecryptionResult(False, error="No valid passphrase found")
    
    def _try_import_secret_key(self, file_path: str, passphrase: str) -> bool:
        """Intenta importar clave secreta con passphrase"""
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                # Crear keyring temporal
                temp_keyring = os.path.join(temp_dir, "temp_keyring.gpg")
                
                # Intentar importar la clave secreta
                cmd = [
                    'gpg',
                    '--homedir', temp_dir,
                    '--batch',
                    '--yes',
                    '--quiet',
                    '--pinentry-mode', 'loopback',
                    '--passphrase', passphrase,
                    '--import', file_path
                ]
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                
                # Si no hay error, la importación fue exitosa
                return result.returncode == 0
                
        except Exception as e:
            logger.debug(f"Error probando passphrase en {file_path}: {e}")
            return False
    
    def _try_decrypt_keyring_file(self, file_path: str, passphrase: str) -> bool:
        """Intenta descifrar archivo keyring"""
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                # Intentar listar claves del keyring con passphrase
                cmd = [
                    'gpg',
                    '--homedir', temp_dir,
                    '--batch',
                    '--yes',
                    '--quiet',
                    '--pinentry-mode', 'loopback',
                    '--passphrase', passphrase,
                    '--list-secret-keys',
                    '--keyring', file_path
                ]
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                
                return result.returncode == 0
                
        except Exception as e:
            logger.debug(f"Error probando passphrase en keyring {file_path}: {e}")
            return False
    
    def _try_decrypt_message_file(self, file_path: str, passphrase: str) -> bool:
        """Intenta descifrar archivo de mensaje"""
        try:
            with tempfile.TemporaryDirectory() as temp_dir:
                # Intentar descifrar mensaje
                cmd = [
                    'gpg',
                    '--homedir', temp_dir,
                    '--batch',
                    '--yes',
                    '--quiet',
                    '--pinentry-mode', 'loopback',
                    '--passphrase', passphrase,
                    '--decrypt', file_path
                ]
                
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                
                # Si no hay error y hay contenido, descifrado exitoso
                return result.returncode == 0 and len(result.stdout.strip()) > 0
                
        except Exception as e:
            logger.debug(f"Error probando passphrase en mensaje {file_path}: {e}")
            return False
    
    def get_decryption_stats(self) -> Dict:
        """Obtiene estadísticas de descifrado"""
        return {
            'total_passphrases': len(self.passphrases),
            'passphrase_file': self.passphrase_file
        }


# Factory function para crear decryptor
def create_decryptor(passphrase_file: str = None) -> PGPDecryptor:
    """Crea instancia de PGPDecryptor"""
    return PGPDecryptor(passphrase_file)