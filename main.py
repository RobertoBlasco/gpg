#!/usr/bin/env python3
"""
Scanner Forense PGP - Punto de Entrada Principal
Responsabilidades ÚNICAMENTE:
- Parsing de argumentos
- Configuración inicial  
- Coordinación entre capas
- Gestión de errores de alto nivel
"""
import sys
import argparse
from pathlib import Path

# Añadir directorios al path
project_root = Path(__file__).parent
sys.path.insert(0, str(project_root))

from business.coordinator import ScanCoordinator


def parse_arguments():
    """Parsea argumentos de línea de comandos"""
    parser = argparse.ArgumentParser(
        description='Scanner Forense PGP - Análisis de artefactos criptográficos',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Ejemplos:
  %(prog)s --scan /ruta/analisis                              # Escanear y extraer metadatos
  %(prog)s --scan . -o resultados.json                       # Escanear con exportación JSON
  %(prog)s --scan . -o hallazgos.csv -f csv                  # Escanear con exportación CSV
  %(prog)s --check-passphrases /ruta/analisis passphrases.txt # Verificar passphrases
  %(prog)s --check-passphrases . -p passwords.txt -o results.json # Verificar con exportación
        '''
    )
    
    # Crear subparsers para las dos acciones principales
    subparsers = parser.add_subparsers(dest='action', help='Acción a realizar')
    subparsers.required = True
    
    # Subparser para --scan
    scan_parser = subparsers.add_parser(
        'scan', 
        aliases=['--scan'],
        help='Escanear directorio y extraer metadatos de artefactos PGP'
    )
    scan_parser.add_argument(
        'directory',
        help='Directorio a escanear'
    )
    scan_parser.add_argument(
        '--config',
        '-c',
        help='Archivo de configuración personalizada'
    )
    scan_parser.add_argument(
        '--verbose',
        '-v',
        action='store_true',
        help='Modo verboso'
    )
    scan_parser.add_argument(
        '--output',
        '-o',
        help='Archivo de salida para resultados'
    )
    scan_parser.add_argument(
        '--format',
        '-f',
        choices=['json', 'csv'],
        default='json',
        help='Formato de exportación: json (completo) o csv (básico) (default: json)'
    )
    
    # Subparser para --check-passphrases
    check_parser = subparsers.add_parser(
        'check-passphrases',
        aliases=['--check-passphrases'],
        help='Verificar passphrases contra artefactos PGP en directorio'
    )
    check_parser.add_argument(
        'directory',
        help='Directorio con artefactos PGP a verificar'
    )
    check_parser.add_argument(
        'passphrase_file',
        help='Archivo de texto con passphrases (una por línea)'
    )
    check_parser.add_argument(
        '--config',
        '-c',
        help='Archivo de configuración personalizada'
    )
    check_parser.add_argument(
        '--verbose',
        '-v',
        action='store_true',
        help='Modo verboso'
    )
    check_parser.add_argument(
        '--output',
        '-o',
        help='Archivo de salida para resultados'
    )
    check_parser.add_argument(
        '--format',
        '-f',
        choices=['json', 'csv'],
        default='json',
        help='Formato de exportación: json (completo) o csv (básico) (default: json)'
    )
    
    return parser.parse_args()


def load_configuration(config_file=None):
    """Carga configuración de la aplicación"""
    default_config = {
        'max_file_size': 100 * 1024 * 1024,  # 100MB
        'scan_binary': True,
        'scan_ascii': True,
        'threads': 1,  # Single-threaded por defecto
        'output_format': 'rich'
    }
    
    if config_file and Path(config_file).exists():
        import json
        try:
            with open(config_file, 'r') as f:
                custom_config = json.load(f)
                default_config.update(custom_config)
        except Exception as e:
            print(f"Warning: No se pudo cargar configuración: {e}")
    
    return default_config


def export_results_csv(results, output_file):
    """Exporta resultados a archivo CSV con campos básicos"""
    if not results or not output_file:
        return
    
    import csv
    
    try:
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            
            # Header
            writer.writerow(['file_path', 'file_name', 'file_type', 'fingerprint'])
            
            # Data rows
            for finding in results['findings']:
                writer.writerow([
                    finding['file_path'],
                    finding['file_name'], 
                    finding['file_type'],
                    finding['fingerprint']
                ])
        
        print(f"Resultados CSV exportados a: {output_file}")
        
    except Exception as e:
        print(f"Error exportando CSV: {e}")


def export_results_full_json(results, output_file):
    """Exporta resultados completos a archivo JSON"""
    if not results or not output_file:
        return
    
    import json
    from datetime import datetime
    
    # Preparar datos para exportación
    export_data = {
        'scan_metadata': {
            'timestamp': datetime.now().isoformat(),
            'version': '1.0.0',
            'total_findings': len(results['findings'])
        },
        'summary': results['summary'],
        'findings': []
    }
    
    # Convertir findings para JSON
    for finding in results['findings']:
        json_finding = {
            'timestamp': finding['timestamp'].isoformat(),
            'file_path': finding['file_path'],
            'file_name': finding['file_name'],
            'file_size': finding['file_size'],
            'file_type': finding['file_type'],
            'subtype': finding['subtype'],
            'fingerprint': finding['fingerprint'],
            'significance': finding['significance'],
            'properties_count': finding['properties_count'],
            'properties': finding['properties']
        }
        export_data['findings'].append(json_finding)
    
    try:
        with open(output_file, 'w') as f:
            json.dump(export_data, f, indent=2, default=str)
        print(f"Resultados exportados a: {output_file}")
    except Exception as e:
        print(f"Error exportando resultados: {e}")


def execute_scan_mode(args, config, target_dir):
    """Ejecuta modo scan - solo extracción de metadatos"""
    # No configurar archivo de passphrases en modo scan
    coordinator = ScanCoordinator(config)
    success = coordinator.start_scan(target_dir)
    
    # Exportar resultados si se solicitó
    if args.output and success:
        results = coordinator.get_scan_results()
        if results:
            if args.format == 'csv':
                export_results_csv(results, args.output)
            else:
                export_results_full_json(results, args.output)
    
    return success


def execute_check_passphrases_mode(args, config, target_dir):
    """Ejecuta modo check-passphrases - verificación de passphrases"""
    # Validar archivo de passphrases (obligatorio en este modo)
    passphrase_path = Path(args.passphrase_file)
    if not passphrase_path.exists():
        print(f"ERROR: Archivo de passphrases no existe: {passphrase_path}")
        sys.exit(1)
    if not passphrase_path.is_file():
        print(f"ERROR: La ruta no es un archivo: {passphrase_path}")
        sys.exit(1)
    
    # Configurar archivo de passphrases
    config['passphrase_file'] = str(passphrase_path.resolve())
    
    # Crear coordinador y ejecutar escaneo con verificación de passphrases
    coordinator = ScanCoordinator(config)
    success = coordinator.start_scan(target_dir)
    
    # Exportar resultados si se solicitó
    if args.output and success:
        results = coordinator.get_scan_results()
        if results:
            if args.format == 'csv':
                export_results_csv(results, args.output)
            else:
                export_results_full_json(results, args.output)
    
    return success


def main():
    """Función principal - Solo coordinación de alto nivel"""
    try:
        # Parsear argumentos
        args = parse_arguments()
        
        # Cargar configuración
        config = load_configuration(args.config)
        
        # Validar directorio
        target_dir = Path(args.directory).resolve()
        if not target_dir.exists():
            print(f"ERROR: Directorio no existe: {target_dir}")
            sys.exit(1)
        
        if not target_dir.is_dir():
            print(f"ERROR: La ruta no es un directorio: {target_dir}")
            sys.exit(1)
        
        # Configurar según la acción seleccionada
        if args.action in ['scan', '--scan']:
            # Modo scan: solo metadatos, sin passphrases
            config['mode'] = 'scan'
            success = execute_scan_mode(args, config, target_dir)
            
        elif args.action in ['check-passphrases', '--check-passphrases']:
            # Modo check-passphrases: verificar passphrases
            config['mode'] = 'check-passphrases'
            success = execute_check_passphrases_mode(args, config, target_dir)
            
        else:
            print(f"ERROR: Acción no reconocida: {args.action}")
            sys.exit(1)
        
        # Exit code
        sys.exit(0 if success else 1)
        
    except KeyboardInterrupt:
        print("\nEscaneo interrumpido por el usuario")
        sys.exit(130)  # Standard exit code for Ctrl+C
    except Exception as e:
        print(f"ERROR CRÍTICO: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()