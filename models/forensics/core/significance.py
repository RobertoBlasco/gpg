"""
ForensicSignificance - Evaluación de significancia forense de artefactos PGP
"""
from enum import Enum
from ..core.artifact import ArtifactType, KeyType


class SignificanceLevel(Enum):
    """Niveles de significancia forense"""
    CRITICAL = "CRÍTICA"
    HIGH = "ALTA"
    MEDIUM = "MEDIA"
    LOW = "BAJA"


class ForensicSignificance:
    """
    Evaluador de significancia forense para artefactos PGP
    """
    
    @staticmethod
    def evaluate_artifact(artifact):
        """
        Evalúa la significancia forense de un artefacto PGP
        
        Args:
            artifact: PGPArtifact instance
            
        Returns:
            SignificanceLevel: Nivel de significancia forense
        """
        if artifact.artifact_type == ArtifactType.KEY:
            return ForensicSignificance._evaluate_key_significance(artifact)
        elif artifact.artifact_type == ArtifactType.SIGNED_FILE:
            return ForensicSignificance._evaluate_signed_file_significance(artifact)
        elif artifact.artifact_type == ArtifactType.ENCRYPTED_FILE:
            return ForensicSignificance._evaluate_encrypted_file_significance(artifact)
        else:
            return SignificanceLevel.LOW
    
    @staticmethod
    def _evaluate_key_significance(artifact):
        """Evalúa significancia de claves PGP"""
        if artifact.key_type == KeyType.SECRET:
            # Claves secretas son siempre críticas
            if artifact.is_primary:
                return SignificanceLevel.CRITICAL  # Clave secreta principal
            else:
                return SignificanceLevel.HIGH      # Subclave secreta
        elif artifact.key_type == KeyType.PUBLIC:
            # Claves públicas tienen menor significancia
            if artifact.is_primary:
                return SignificanceLevel.MEDIUM    # Clave pública principal
            else:
                return SignificanceLevel.LOW       # Subclave pública
        else:
            return SignificanceLevel.LOW
    
    @staticmethod
    def _evaluate_signed_file_significance(artifact):
        """Evalúa significancia de archivos firmados"""
        # Los archivos firmados indican actividad de firma
        return SignificanceLevel.HIGH
    
    @staticmethod
    def _evaluate_encrypted_file_significance(artifact):
        """Evalúa significancia de archivos cifrados"""
        # Los archivos cifrados indican comunicación privada
        return SignificanceLevel.HIGH
    
    @staticmethod
    def get_significance_description(level):
        """
        Retorna descripción forense del nivel de significancia
        
        Args:
            level: SignificanceLevel
            
        Returns:
            str: Descripción detallada para reportes forenses
        """
        descriptions = {
            SignificanceLevel.CRITICAL: (
                "EVIDENCIA CRÍTICA: Posesión de clave secreta implica control "
                "total sobre identidad digital y capacidad de suplantación"
            ),
            SignificanceLevel.HIGH: (
                "EVIDENCIA ALTA: Indica actividad criptográfica activa, "
                "comunicaciones privadas o capacidad de verificación"
            ),
            SignificanceLevel.MEDIUM: (
                "EVIDENCIA MEDIA: Conocimiento de identidades digitales, "
                "posible relación con sujetos investigados"
            ),
            SignificanceLevel.LOW: (
                "EVIDENCIA BAJA: Presencia de material criptográfico "
                "sin implicaciones directas de actividad maliciosa"
            )
        }
        return descriptions.get(level, "Descripción no disponible")
    
    @staticmethod
    def get_investigative_actions(level):
        """
        Retorna acciones investigativas recomendadas por nivel
        
        Args:
            level: SignificanceLevel
            
        Returns:
            list: Lista de acciones recomendadas
        """
        actions = {
            SignificanceLevel.CRITICAL: [
                "Análisis inmediato de todas las comunicaciones asociadas",
                "Búsqueda de archivos firmados con esta clave",
                "Verificación de autoría de documentos digitales",
                "Análisis temporal de uso de la clave",
                "Correlación con actividad de red"
            ],
            SignificanceLevel.HIGH: [
                "Análisis de patrones de comunicación",
                "Búsqueda de archivos relacionados",
                "Verificación de firmas digitales",
                "Análisis de metadatos temporales"
            ],
            SignificanceLevel.MEDIUM: [
                "Catalogar identidades conocidas",
                "Mapear relaciones entre claves",
                "Análisis de contexto de uso"
            ],
            SignificanceLevel.LOW: [
                "Documentar para referencia futura",
                "Incluir en inventario de artefactos"
            ]
        }
        return actions.get(level, [])