#!/usr/bin/env python3
"""
Test de parsing binario PGP con datos sintéticos
"""
import sys
from pathlib import Path

# Añadir directorios al path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

def test_binary_parsing():
    """Test parsing binario con datos sintéticos"""
    
    print("=== TEST DE PARSING BINARIO ===")
    
    try:
        from models.pgp import PGPUtils
        from models.forensics import PGPArtifactExtractor
        from models.pgp.parsers.binary_parser import BinaryPGPParser
        print("✅ Imports exitosos")
    except Exception as e:
        print(f"❌ Error en imports: {e}")
        return False
    
    # Crear datos binarios sintéticos que simulan un packet PGP
    # Formato: [Header][Length][Packet Data]
    test_cases = [
        {
            'name': 'Secret Key Packet (Tag 5)',
            'data': bytes([
                0x95,  # Old format: 1001 0101 (tag=5, length_type=1) 
                0x00, 0x20,  # Length: 32 bytes
                0x04,  # Version 4
                0x12, 0x34, 0x56, 0x78,  # Creation time
                0x01,  # RSA algorithm
                # Key material (dummy data)
                *([0xAB] * 27)
            ])
        },
        {
            'name': 'Public Key Packet (Tag 6)', 
            'data': bytes([
                0x9A,  # Old format: 1001 1010 (tag=6, length_type=2) - FIXED!
                0x00, 0x00, 0x00, 0x20,  # Length: 32 bytes
                0x04,  # Version 4
                0x12, 0x34, 0x56, 0x78,  # Creation time
                0x01,  # RSA algorithm
                # Key material (dummy data)
                *([0xCD] * 23)
            ])
        },
        {
            'name': 'Binary Garbage',
            'data': b'This is not PGP binary data at all!'
        }
    ]
    
    extractor = PGPArtifactExtractor()
    
    for i, test_case in enumerate(test_cases, 1):
        print(f"\n--- TEST {i}: {test_case['name']} ---")
        
        try:
            # Test parser directo
            binary_info = BinaryPGPParser.extract_basic_info(test_case['data'])
            if binary_info:
                print(f"✅ Parser binario exitoso:")
                print(f"   Fingerprint: {binary_info['fingerprint'][:16]}...")
                print(f"   Algorithm: {binary_info['algorithm']}")
                print(f"   Key size: {binary_info['key_size']}")
                print(f"   Is binary: {binary_info['is_binary']}")
            else:
                print("❌ Parser binario falló")
                continue
            
            # Test identificación
            pgp_obj = PGPUtils.identify_and_create(test_case['data'])
            if pgp_obj:
                print(f"✅ PGP object: {type(pgp_obj).__name__}")
                
                # Check attributes
                attrs_to_check = ['fingerprint', 'algorithm', 'key_size', 'keyring_id']
                for attr in attrs_to_check:
                    if hasattr(pgp_obj, attr):
                        value = getattr(pgp_obj, attr)
                        if value:
                            print(f"   {attr}: {str(value)[:20]}{'...' if len(str(value)) > 20 else ''}")
            else:
                print("❌ No PGP object created")
                continue
            
            # Test extracción completa
            fake_path = f"/test/synthetic_{i}.bin"
            traces = extractor.extract_from_file(fake_path, test_case['data'])
            print(f"🎯 Traces extracted: {len(traces)}")
            
            for trace in traces:
                print(f"   Type: {trace.file_type.value}:{trace.subtype.value if trace.subtype else 'None'}")
                print(f"   Fingerprint: {trace.fingerprint[:16]}...")
                print(f"   Properties: {len(trace.pgp_properties)} campos")
                
        except Exception as e:
            print(f"❌ Error: {e}")
            import traceback
            traceback.print_exc()
    
    print(f"\n=== RESUMEN ===")
    print("Test de parsing binario completado")
    return True

if __name__ == "__main__":
    success = test_binary_parsing()
    sys.exit(0 if success else 1)