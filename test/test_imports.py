#!/usr/bin/env python3
"""
Test temporal de imports de la nueva estructura
"""
import sys
from pathlib import Path

# Añadir directorios al path
project_root = Path(__file__).parent.parent
sys.path.append(str(project_root))

print("=== DIAGNÓSTICO DE IMPORTS ===")

# Test 1: Imports del package pgp
try:
    from models.pgp import PGPUtils, PGPType, PGPFormat
    print('✅ models.pgp imports básicos: OK')
except Exception as e:
    print(f'❌ models.pgp imports básicos: {e}')

# Test 2: Imports del package forensics  
try:
    from models.forensics import PGPArtifact, PGPArtifactExtractor
    print('✅ models.forensics imports básicos: OK')
except Exception as e:
    print(f'❌ models.forensics imports básicos: {e}')

# Test 3: Imports específicos de objetos PGP
try:
    from models.pgp import PGPSecretKey, PGPPublicKey, PGPKeyRing
    print('✅ models.pgp objetos específicos: OK')
except Exception as e:
    print(f'❌ models.pgp objetos específicos: {e}')

# Test 4: Test del rich_forensic_scanner actual
try:
    from rich_forensic_scanner import RichForensicScanner
    print('✅ rich_forensic_scanner import: OK')
except Exception as e:
    print(f'❌ rich_forensic_scanner import: {e}')

print("=== FIN DIAGNÓSTICO ===")