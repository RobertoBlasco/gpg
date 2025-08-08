#!/usr/bin/env python3
"""
Test de la nueva implementación con artefactos PGP reales
"""
import sys
import os
from pathlib import Path

# Añadir directorios al path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

def test_new_implementation():
    """Prueba la nueva implementación con artefactos reales"""
    
    print("=== TEST DE NUEVA IMPLEMENTACIÓN ===")
    
    # Verificar imports
    try:
        from models.pgp import PGPUtils, Traza, PGPFileType, PGPSubType
        from models.forensics import PGPArtifactExtractor
        print("✅ Imports exitosos")
    except Exception as e:
        print(f"❌ Error en imports: {e}")
        return
    
    # Crear extractor
    try:
        extractor = PGPArtifactExtractor()
        print("✅ PGPArtifactExtractor creado")
    except Exception as e:
        print(f"❌ Error creando extractor: {e}")
        return
    
    # Directorio de artefactos
    artifacts_dir = Path("/run/media/rj/ANALISIS/gpg/out/")
    if not artifacts_dir.exists():
        print(f"❌ Directorio no existe: {artifacts_dir}")
        return
    
    print(f"✅ Directorio encontrado: {artifacts_dir}")
    
    # Obtener TODOS los archivos PGP del directorio
    pgp_files = []
    extensions = ['.asc', '.gpg', '.pgp', '.sig']
    
    for ext in extensions:
        files = list(artifacts_dir.rglob(f'*{ext}'))  # Todos los archivos de esta extensión
        pgp_files.extend(files)
    
    print(f"✅ Archivos a probar: {len(pgp_files)}")
    
    # Probar cada archivo
    total_traces = 0
    success_count = 0
    
    for i, file_path in enumerate(pgp_files, 1):  # Todos los archivos
        # print(f"\n--- ARCHIVO {i}: {file_path.name} ---")
        
        try:
            # Leer archivo
            with open(file_path, 'rb') as f:
                content = f.read()
            
            if len(content) == 0:
                print("⚠️ Archivo vacío, saltando")
                continue
                
            # print(f"📁 Tamaño: {len(content):,} bytes")
            
            # Extraer trazas
            traces = extractor.extract_from_file(str(file_path), content)
            for trace in traces :
                #print (trace.to_hansken_trace())
                print (f"{len(content)}\t{trace.filename}\t{trace.file_type.value}\t{trace.subtype.value}\t{trace.fingerprint}")
            # print(f"🎯 Trazas extraídas: {len(traces)}")
            
            # # Mostrar primeras 3 trazas
            # for j, trace in enumerate(traces[:3], 1):
            #     print(f"   Traza {j}: {trace.file_type.value}:{trace.subtype.value if trace.subtype else 'None'}")
            #     print(f"             Fingerprint: {trace.fingerprint[:16]}...")
            #     print(f"             Propiedades: {len(trace.pgp_properties)} campos")
            
            total_traces += len(traces)
            success_count += 1
            
        except Exception as e:
            print(f"❌ Error procesando {file_path.name}: {e}")
            import traceback
            traceback.print_exc()
    
    # Resumen
    print(f"\n=== RESUMEN ===")
    print(f"Archivos procesados exitosamente: {success_count}/{len(pgp_files)}")
    print(f"Total de trazas extraídas: {total_traces}")
    print(f"Promedio trazas por archivo: {total_traces/success_count:.1f}" if success_count > 0 else "N/A")
    
    return success_count > 0

if __name__ == "__main__":
    success = test_new_implementation()
    sys.exit(0 if success else 1)