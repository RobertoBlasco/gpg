#!/usr/bin/env python3
"""
Scanner Forense con Rich - Cross-platform (Linux/Windows)
Interfaz visual de máximo rendimiento sin impacto en el análisis
"""
import sys
import os
import time
import platform
from pathlib import Path
from collections import defaultdict
import threading
from datetime import datetime

# Añadir directorios al path
project_root = Path(__file__).parent.parent
sys.path.append(str(project_root))

from models.pgp import PGPUtils, PGPFormat, PGPType
from models.forensics import PGPArtifactExtractor

# Rich imports
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.layout import Layout
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn, TaskProgressColumn
from rich.align import Align


class RichForensicScanner:
    """Scanner forense cross-platform con Rich"""
    
    def __init__(self):
        self.results = []
        self.statistics = {
            'files_processed': 0,
            'pgp_artifacts': 0,
            'pgp_traces': 0,  # Nuevo: contar trazas individuales
            'current_file': '',
            'start_time': None,
            'errors': 0,
            'by_significance': defaultdict(int)
        }
        self.pgp_findings = []
        self.running = True
        
        # Inicializar extractor PGP forense
        self.pgp_extractor = PGPArtifactExtractor()
        
        # Configurar console para Windows/Linux
        self.console = Console(
            force_terminal=True,
            width=100,
            legacy_windows=platform.system() == 'Windows'
        )
        
    def _is_pgp_candidate(self, header_bytes):
        """Filtro rápido ULTRA ESTRICTO - Sin impacto en rendimiento"""
        if len(header_bytes) < 1:
            return False
        
        # ASCII headers - Detección rápida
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
        
        # Binary validation ultra estricta
        if len(header_bytes) >= 3 and (header_bytes[0] & 0x80) != 0:
            return self._validate_pgp_binary_strict(header_bytes)
        
        return False
    
    def _validate_pgp_binary_strict(self, header_bytes):
        """Validación binaria ultra estricta y rápida"""
        if len(header_bytes) < 3:
            return False
            
        first_byte = header_bytes[0]
        
        # Old format: 10TTLLLL (bits 7-6 = 10)
        if (first_byte & 0xC0) == 0x80:
            packet_tag = (first_byte & 0x3C) >> 2
            length_type = first_byte & 0x03
            
            # Solo tags más comunes
            if packet_tag not in {1, 2, 5, 6}:
                return False
                
            if length_type == 0 and len(header_bytes) >= 2:
                return 20 <= header_bytes[1] <= 8192
            elif length_type == 1 and len(header_bytes) >= 3:
                length = (header_bytes[1] << 8) | header_bytes[2]
                return 20 <= length <= 8192
            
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
    
    def analyze_file_ultra_fast(self, file_path):
        """Análisis ultra rápido sin bloqueos"""
        try:
            # Actualizar archivo actual (thread-safe)
            self.statistics['current_file'] = str(file_path)
            
            # Comprobar tamaño antes de leer, si es 0 no se procesa
            if os.path.getsize(file_path) == 0:
                self.statistics['files_processed'] += 1
                return False
            
            # Leer solo header para filtro
            with open(file_path, 'rb') as f:
                header_bytes = f.read(64)
                f.seek(0, 2)
                file_size = f.tell()
            
            # Filtro ultra rápido
            if not self._is_pgp_candidate(header_bytes):
                self.statistics['files_processed'] += 1
                return False
            
            # Solo si pasa filtro - análisis completo con extractor forense
            with open(file_path, 'rb') as f:
                content = f.read()
            
            # Usar el nuevo extractor PGP para obtener trazas forenses
            traces = self.pgp_extractor.extract_from_file(str(file_path), content)
            
            if traces:
                # Procesar cada traza encontrada
                for trace in traces:
                    file_type_name = trace.file_type.value
                    subtype_name = trace.subtype.value if trace.subtype else None
                    type_display = f"{file_type_name}:{subtype_name}" if subtype_name else file_type_name
                    
                    significance = self._get_significance_from_trace(trace)
                    
                    # Agregar hallazgo por cada traza
                    finding = {
                        'path': str(file_path),
                        'type': type_display,
                        'significance': significance,
                        'size': file_size,
                        'time': datetime.now().strftime("%H:%M:%S"),
                        'fingerprint': trace.fingerprint[:16] + '...' if trace.fingerprint else 'N/A',
                        'properties_count': len(trace.pgp_properties),
                        'trace_data': trace  # Guardar traza completa para reporte detallado
                    }
                    self.pgp_findings.append(finding)
                    
                    self.statistics['by_significance'][significance] += 1
                
                self.statistics['pgp_artifacts'] += 1
                self.statistics['pgp_traces'] += len(traces)
                self.statistics['files_processed'] += 1
                return True
            
            self.statistics['files_processed'] += 1
            return False
            
        except Exception:
            self.statistics['errors'] += 1
            self.statistics['files_processed'] += 1
            return False
    
    def _get_significance_from_trace(self, trace):
        """Evalúa significancia forense basada en trazas"""
        from models.pgp.core.traza import PGPFileType, PGPSubType
        
        file_type = trace.file_type
        subtype = trace.subtype
        
        # Significancia basada en tipo de archivo
        base_significance = {
            PGPFileType.SECRET_KEY: 'CRÍTICA',
            PGPFileType.KEYRING: 'ALTA', 
            PGPFileType.MESSAGE: 'ALTA',
            PGPFileType.SIGNATURE: 'MEDIA',
            PGPFileType.PUBLIC_KEY: 'BAJA',
            PGPFileType.UNKNOWN: 'BAJA'
        }
        
        significance = base_significance.get(file_type, 'BAJA')
        
        # Ajustar significancia por subtipo
        if subtype == PGPSubType.SEC:  # Secret key principal
            significance = 'CRÍTICA'
        elif subtype == PGPSubType.SSB:  # Secret subkey 
            significance = 'ALTA'
        
        return significance
    
    def _get_significance(self, pgp_type):
        """Evalúa significancia forense (método legacy)"""
        significance_map = {
            PGPType.SECRET_KEY: 'CRÍTICA',
            PGPType.KEYRING: 'ALTA',
            PGPType.MESSAGE: 'ALTA',
            PGPType.SIGNATURE: 'MEDIA',
            PGPType.PUBLIC_KEY: 'BAJA'
        }
        return significance_map.get(pgp_type, 'BAJA')
    
    def create_layout(self):
        """Crea layout optimizado para ambas plataformas"""
        layout = Layout()
        
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="main", ratio=1),
            Layout(name="footer", size=2)
        )
        
        layout["main"].split_row(
            Layout(name="stats", ratio=1),
            Layout(name="findings", ratio=2)
        )
        
        return layout
    
    def update_display(self, layout):
        """Actualización ultra rápida del display"""
        elapsed = time.time() - self.statistics['start_time'] if self.statistics['start_time'] else 0
        
        # Header con detección de SO
        os_info = f"{platform.system()} {platform.release()}"
        title = Text(f"SCANNER FORENSE PGP - {os_info} 🔍", style="bold magenta", justify="center")
        layout["header"].update(Panel(title, style="bright_blue"))
        
        # Stats panel
        stats_grid = Table.grid()
        stats_grid.add_column(style="cyan", justify="right", width=15)
        stats_grid.add_column(style="white")
        
        stats_grid.add_row("Tiempo:", f"{elapsed:.1f}s")
        stats_grid.add_row("Archivos:", f"{self.statistics['files_processed']:,}")
        stats_grid.add_row("Artefactos:", f"{self.statistics['pgp_artifacts']}")
        stats_grid.add_row("Trazas:", f"{self.statistics['pgp_traces']}")
        stats_grid.add_row("Errores:", f"{self.statistics['errors']}")
        stats_grid.add_row("", "")
        
        # Por significancia
        for sig, emoji in [('CRÍTICA', ""), ('ALTA', ""), ('MEDIA', ""), ('BAJA', "")]:
            count = self.statistics['by_significance'][sig]
            stats_grid.add_row(f"{emoji} {sig}:", f"{count}")
        
        # Archivo actual
        current_path = self.statistics['current_file']
        current_name = os.path.basename(current_path) if current_path else "N/A"
        if len(current_path) > 100:
            current_path = "..." + current_path[-97:]
        
        size_str = "N/A"
        # Obtener tamaño del archivo actual
        try:
            current_size = os.path.getsize(self.statistics['current_file'])
            size_str = f"{current_size:,} bytes"
        except Exception:
            size_str = "N/A"
        
        stats_grid.add_row("", "")
        stats_grid.add_row("Fichero:", current_name)
        stats_grid.add_row("Ruta:", current_path)
        stats_grid.add_row("Tamaño:", size_str)
        
        layout["stats"].update(Panel(stats_grid, title="Estadísticas", style="green"))
        
        # Findings panel
        findings_table = Table()
        findings_table.add_column("Hora", style="dim", width=8)
        findings_table.add_column("Nivel")
        findings_table.add_column("Tipo")
        findings_table.add_column("Archivo", style="cyan", width=45)
        findings_table.add_column("Fingerprint", style="yellow", width=20)
        findings_table.add_column("Props", style="dim", width=5)
        
        # Últimos 12 hallazgos
        recent = self.pgp_findings[-12:] if len(self.pgp_findings) > 12 else self.pgp_findings
        
        for finding in recent:
            # Estilo por significancia
            sig_styles = {
                'CRÍTICA': ('CRÍTICA', 'bold red'),
                'ALTA': ('ALTA', 'bold yellow'),  
                'MEDIA': ('MEDIA', 'bold cyan'),
                'BAJA': ('BAJA', 'dim')
            }
            
            sig_text, sig_style = sig_styles.get(finding['significance'], ('BAJA', 'dim'))
            
            # Truncar path para display
            path = finding['path']
            if len(path) > 35:
                path = "..." + path[-32:]
            
            fingerprint = finding.get('fingerprint', 'N/A')
            props_count = finding.get('properties_count', 0)
            
            findings_table.add_row(
                finding['time'],
                Text(sig_text, style=sig_style),
                finding['type'],
                path,
                fingerprint,
                str(props_count)
            )
        
        layout["findings"].update(Panel(findings_table, title="Artefactos PGP", style="yellow"))
        
        # Footer
        rate = self.statistics['files_processed'] / elapsed if elapsed > 0 else 0
        footer_text = f"🚀 Velocidad: {rate:.0f} archivos/seg | Ctrl+C para detener"
        layout["footer"].update(Panel(Text(footer_text, justify="center", style="dim")))
    
    def scanner_worker(self, directory):
        """Worker de escaneo - máximo rendimiento"""
        for root, dirs, files in os.walk(directory):
            if not self.running:
                break
                
            root_path = Path(root)
            for filename in files:
                if not self.running:
                    break
                    
                file_path = root_path / filename
                self.analyze_file_ultra_fast(file_path)
        
        self.running = False
    
    def start_scan(self, directory):
        """Inicia escaneo con Rich"""
        self.console.print(f"[bold green]Scanner Forense PGP iniciado[/bold green]")
        self.console.print(f"Directorio: [cyan]{directory}[/cyan]")
        self.console.print(f"Sistema: [yellow]{platform.system()} {platform.release()}[/yellow]")
        
        time.sleep(1)
        self.statistics['start_time'] = time.time()
        
        # Crear layout
        layout = self.create_layout()
        
        # Iniciar scanner worker
        scanner_thread = threading.Thread(target=self.scanner_worker, args=(directory,))
        scanner_thread.daemon = True
        scanner_thread.start()
        
        # Live display
        with Live(layout, refresh_per_second=4, screen=True) as live:
            try:
                while self.running:
                    self.update_display(layout)
                    time.sleep(0.25)  # Update cada 250ms
                    
            except KeyboardInterrupt:
                self.console.print("\n[red]Análisis interrumpido[/red]")
                self.running = False
        
        scanner_thread.join()
        self.show_final_report()
    
    def show_final_report(self):
        """Reporte final elegante"""
        elapsed = time.time() - self.statistics['start_time']
        
        # Panel principal
        self.console.print()
        title = Text("ANÁLISIS FORENSE COMPLETADO", style="bold green", justify="center")
        
        # Tabla de resumen
        summary_table = Table.grid(padding=1)
        summary_table.add_column(style="cyan bold", justify="right")
        summary_table.add_column(style="white")
        
        summary_table.add_row("Tiempo total:", f"{elapsed:.1f} segundos")
        summary_table.add_row("Archivos procesados:", f"{self.statistics['files_processed']:,}")
        summary_table.add_row("Artefactos PGP:", f"{self.statistics['pgp_artifacts']}")
        summary_table.add_row("Trazas forenses:", f"{self.statistics['pgp_traces']}")
        summary_table.add_row("Velocidad promedio:", f"{self.statistics['files_processed']/elapsed:.0f} archivos/seg")
        summary_table.add_row("Errores:", f"{self.statistics['errors']}")
        
        self.console.print(Panel(summary_table, title=title, style="green"))
        
        # Tabla de hallazgos si hay
        if self.pgp_findings:
            self.console.print()
            findings_table = Table(title="Resumen de Artefactos Encontrados")
            findings_table.add_column("Significancia", style="bold")
            findings_table.add_column("Tipo", style="cyan")
            findings_table.add_column("Archivo")
            findings_table.add_column("Fingerprint", style="yellow")
            findings_table.add_column("Props", style="dim", justify="right")
            findings_table.add_column("Tamaño", justify="right", style="dim")
            
            for finding in self.pgp_findings:
                sig_styles = {
                    'CRÍTICA': '[red]CRÍTICA[/red]',
                    'ALTA': '[yellow]ALTA[/yellow]',
                    'MEDIA': '[cyan]MEDIA[/cyan]',
                    'BAJA': '[dim]BAJA[/dim]'
                }
                
                sig_display = sig_styles.get(finding['significance'], '[dim]BAJA[/dim]')
                
                fingerprint = finding.get('fingerprint', 'N/A')
                props_count = finding.get('properties_count', 0)
                
                findings_table.add_row(
                    sig_display,
                    finding['type'],
                    finding['path'],
                    fingerprint,
                    str(props_count),
                    f"{finding['size']:,} bytes"
                )
            
            self.console.print(findings_table)
        
        self.console.print()
        self.console.print("[green]✅ Análisis completado exitosamente[/green]")


def main():
    """Función principal cross-platform"""
    if len(sys.argv) > 1:
        target_dir = Path(sys.argv[1])
    else:
        target_dir = Path(".")
    
    if not target_dir.exists():
        console = Console()
        console.print(f"[red]ERROR: Directorio no existe: {target_dir}[/red]")
        return
    
    scanner = RichForensicScanner()
    scanner.start_scan(target_dir)


if __name__ == "__main__":
    main()