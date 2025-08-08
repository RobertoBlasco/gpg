"""
Sistema de logging centralizado para el proyecto PGP
Proporciona logging tanto a stdout como a archivo con formato consistente
"""
import logging
import sys
from pathlib import Path
from datetime import datetime


class PGPLogger:
    """Configurador de logging centralizado para análisis PGP"""
    
    def __init__(self, name="pgp_analyzer", log_dir="logs", log_level=logging.INFO):
        self.name = name
        self.log_dir = Path(log_dir)
        self.log_level = log_level
        self.logger = None
        self._setup_logger()
    
    def _setup_logger(self):
        """Configura el logger con handlers para stdout y archivo"""
        # Crear logger principal
        self.logger = logging.getLogger(self.name)
        self.logger.setLevel(self.log_level)
        
        # Evitar duplicar handlers si ya existe
        if self.logger.handlers:
            return self.logger
        
        # Crear directorio de logs si no existe (incluye directorios padre)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        
        # Formato de logging
        formatter = logging.Formatter(
            fmt='%(asctime)s | %(name)s | %(levelname)-8s | %(funcName)s:%(lineno)d | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # Handler para stdout (consola)
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(self.log_level)
        console_handler.setFormatter(formatter)
        self.logger.addHandler(console_handler)
        
        # Handler para archivo
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        log_file = self.log_dir / f"{self.name}_{timestamp}.log"
        
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setLevel(self.log_level)
        file_handler.setFormatter(formatter)
        self.logger.addHandler(file_handler)
        
        # Log inicial
        self.logger.info(f"Logger inicializado - Archivo: {log_file}")
        
        return self.logger
    
    def get_logger(self):
        """Retorna el logger configurado"""
        return self.logger
    
    @classmethod
    def setup_test_logger(cls, test_name, log_level=logging.DEBUG):
        """Configuración específica para tests"""
        return cls(
            name=f"test_{test_name}",
            log_dir="logs/tests",
            log_level=log_level
        ).get_logger()
    
    @classmethod
    def setup_main_logger(cls, log_level=logging.INFO):
        """Configuración para el script principal"""
        return cls(
            name="pgp_main",
            log_dir="logs",
            log_level=log_level
        ).get_logger()


def get_logger(name="pgp_analyzer", log_level=logging.INFO):
    """
    Función helper para obtener logger configurado rápidamente
    
    Args:
        name: Nombre del logger
        log_level: Nivel de logging (DEBUG, INFO, WARNING, ERROR)
    
    Returns:
        logging.Logger: Logger configurado
    """
    pgp_logger = PGPLogger(name=name, log_level=log_level)
    return pgp_logger.get_logger()


# Configuraciones predefinidas para diferentes componentes
def get_test_logger(test_name):
    """Logger para archivos de test"""
    return PGPLogger.setup_test_logger(test_name, log_level=logging.DEBUG)

def get_main_logger():
    """Logger para script principal"""
    return PGPLogger.setup_main_logger(log_level=logging.INFO)

def get_utils_logger():
    """Logger para utilidades PGP"""
    return get_logger("pgp_utils", log_level=logging.INFO)

def get_parser_logger():
    """Logger para parsing PGP"""
    return get_logger("pgp_parser", log_level=logging.DEBUG)