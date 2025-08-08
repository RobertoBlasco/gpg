"""
Forensics Core - Clases base para análisis forense
"""

from .artifact import PGPArtifact
from .significance import ForensicSignificance

__all__ = ['PGPArtifact', 'ForensicSignificance']