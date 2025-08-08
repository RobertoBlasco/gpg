"""
Capa de Presentación - Rich UI
Responsabilidades:
- Interfaz de usuario Rich
- Layouts y tablas
- Actualización en tiempo real
- Reportes finales
"""
import platform
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.layout import Layout
from rich.text import Text
from rich.align import Align


class RichForensicUI:
    """Interfaz Rich para el scanner forense - Solo presentación"""
    
    def __init__(self):
        # Configurar console para Windows/Linux
        self.console = Console(
            force_terminal=True,
            width=120,
            legacy_windows=platform.system() == 'Windows'
        )
        self.layout = None
    
    def show_startup_message(self, directory):
        """Muestra mensaje de inicio"""
        self.console.print(f"[bold green]Scanner Forense PGP iniciado[/bold green]")
        self.console.print(f"Directorio: [cyan]{directory}[/cyan]")
        self.console.print(f"Sistema: [yellow]{platform.system()} {platform.release()}[/yellow]")
        self.console.print()
    
    def create_layout(self):
        """Crea layout optimizado"""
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
        
        self.layout = layout
        return layout
    
    def update_display(self, status_data):
        """Actualiza display con datos de estado"""
        if not self.layout:
            return
        
        # Header
        os_info = f"{platform.system()} {platform.release()}"
        title = Text(f"SCANNER FORENSE PGP - {os_info} 🔍", style="bold magenta", justify="center")
        self.layout["header"].update(Panel(title, style="bright_blue"))
        
        # Stats panel
        self._update_stats_panel(status_data)
        
        # Findings panel
        self._update_findings_panel(status_data.get('recent_findings', []))
        
        # Footer
        self._update_footer_panel(status_data)
    
    def _update_stats_panel(self, status_data):
        """Actualiza panel de estadísticas"""
        stats_grid = Table.grid()
        stats_grid.add_column(style="cyan", justify="right", width=15)
        stats_grid.add_column(style="white")
        
        elapsed = status_data.get('elapsed_time', 0)
        files_processed = status_data.get('files_processed', 0)
        pgp_artifacts = status_data.get('pgp_artifacts', 0)
        pgp_traces = status_data.get('pgp_traces', 0)
        errors = status_data.get('errors', 0)
        files_per_sec = status_data.get('files_per_second', 0)
        
        stats_grid.add_row("Tiempo:", f"{elapsed:.1f}s")
        stats_grid.add_row("Archivos:", f"{files_processed:,}")
        stats_grid.add_row("Artefactos:", f"{pgp_artifacts}")
        stats_grid.add_row("Trazas:", f"{pgp_traces}")
        stats_grid.add_row("Velocidad:", f"{files_per_sec:.0f} arch/s")
        stats_grid.add_row("Errores:", f"{errors}")
        stats_grid.add_row("", "")
        
        # Por significancia
        significance_counts = status_data.get('significance_counts', {})
        for sig, emoji in [('CRÍTICA', "🔴"), ('ALTA', "🟡"), ('MEDIA', "🔵"), ('BAJA', "⚪")]:
            count = significance_counts.get(sig, 0)
            stats_grid.add_row(f"{emoji} {sig}:", f"{count}")
        
        # Archivo actual
        current_file = status_data.get('current_file', '')
        current_name = current_file.split('/')[-1] if current_file else "N/A"
        if len(current_file) > 50:
            display_path = "..." + current_file[-47:]
        else:
            display_path = current_file
        
        stats_grid.add_row("", "")
        stats_grid.add_row("Fichero:", current_name)
        stats_grid.add_row("Ruta:", display_path)
        
        self.layout["stats"].update(Panel(stats_grid, title="Estadísticas", style="green"))
    
    def _update_findings_panel(self, recent_findings):
        """Actualiza panel de hallazgos"""
        findings_table = Table()
        findings_table.add_column("Hora", style="dim", width=8)
        findings_table.add_column("Nivel", width=8)
        findings_table.add_column("Tipo", width=15)
        findings_table.add_column("Archivo", style="cyan", width=35)
        findings_table.add_column("Fingerprint", style="yellow", width=18)
        findings_table.add_column("Props", style="dim", width=5)
        
        # Últimos hallazgos
        for finding in recent_findings[-15:]:  # Últimos 15
            # Estilo por significancia
            sig_styles = {
                'CRÍTICA': ('CRÍTICA', 'bold red'),
                'ALTA': ('ALTA', 'bold yellow'),  
                'MEDIA': ('MEDIA', 'bold cyan'),
                'BAJA': ('BAJA', 'dim')
            }
            
            sig_text, sig_style = sig_styles.get(finding['significance'], ('BAJA', 'dim'))
            
            # Truncar path para display
            file_name = finding['file_name']
            if len(file_name) > 30:
                file_name = file_name[:27] + "..."
            
            timestamp = finding['timestamp'].strftime("%H:%M:%S")
            
            findings_table.add_row(
                timestamp,
                Text(sig_text, style=sig_style),
                finding['type_display'],
                file_name,
                finding['fingerprint_short'],
                str(finding['properties_count'])
            )
        
        self.layout["findings"].update(Panel(findings_table, title="Artefactos PGP Recientes", style="yellow"))
    
    def _update_footer_panel(self, status_data):
        """Actualiza panel inferior"""
        files_per_sec = status_data.get('files_per_second', 0)
        running = status_data.get('running', False)
        
        if running:
            footer_text = f"🚀 Velocidad: {files_per_sec:.0f} archivos/seg | Ctrl+C para detener"
        else:
            footer_text = f"✅ Escaneo completado | {files_per_sec:.0f} archivos/seg promedio"
        
        self.layout["footer"].update(Panel(Text(footer_text, justify="center", style="dim")))
    
    def show_final_report(self, scan_results):
        """Muestra reporte final elegante"""
        summary = scan_results['summary']
        findings = scan_results['findings']
        elapsed = scan_results['elapsed_time']
        
        # Panel principal
        self.console.print()
        title = Text("ANÁLISIS FORENSE COMPLETADO", style="bold green", justify="center")
        
        # Tabla de resumen
        summary_table = Table.grid(padding=1)
        summary_table.add_column(style="cyan bold", justify="right")
        summary_table.add_column(style="white")
        
        summary_table.add_row("Tiempo total:", f"{elapsed:.1f} segundos")
        summary_table.add_row("Archivos procesados:", f"{summary['total_files']:,}")
        summary_table.add_row("Artefactos PGP:", f"{summary['pgp_artifacts']}")
        summary_table.add_row("Trazas forenses:", f"{summary['pgp_traces']}")
        summary_table.add_row("Velocidad promedio:", f"{summary['files_per_second']:.0f} archivos/seg")
        summary_table.add_row("Errores:", f"{summary['errors']}")
        
        self.console.print(Panel(summary_table, title=title, style="green"))
        
        # Breakdown por significancia
        if summary['significance_breakdown']:
            self.console.print()
            sig_table = Table(title="Breakdown por Significancia Forense")
            sig_table.add_column("Nivel", style="bold")
            sig_table.add_column("Cantidad", justify="right", style="cyan")
            sig_table.add_column("Porcentaje", justify="right", style="dim")
            
            total_traces = summary['pgp_traces']
            for sig, count in summary['significance_breakdown'].items():
                if count > 0:
                    percentage = (count / total_traces) * 100 if total_traces > 0 else 0
                    sig_styles = {
                        'CRÍTICA': '[red]CRÍTICA[/red]',
                        'ALTA': '[yellow]ALTA[/yellow]',
                        'MEDIA': '[cyan]MEDIA[/cyan]',
                        'BAJA': '[dim]BAJA[/dim]'
                    }
                    sig_display = sig_styles.get(sig, sig)
                    sig_table.add_row(sig_display, str(count), f"{percentage:.1f}%")
            
            self.console.print(sig_table)
        
        # Tabla de hallazgos detallada si hay
        if findings:
            self.console.print()
            findings_table = Table(title="Resumen Detallado de Artefactos")
            findings_table.add_column("Significancia", style="bold")
            findings_table.add_column("Tipo", style="cyan") 
            findings_table.add_column("Archivo")
            findings_table.add_column("Fingerprint", style="yellow")
            findings_table.add_column("Props", style="dim", justify="right")
            findings_table.add_column("Tamaño", justify="right", style="dim")
            
            for finding in findings[-20:]:  # Solo últimos 20 para no saturar
                sig_styles = {
                    'CRÍTICA': '[red]CRÍTICA[/red]',
                    'ALTA': '[yellow]ALTA[/yellow]',
                    'MEDIA': '[cyan]MEDIA[/cyan]',
                    'BAJA': '[dim]BAJA[/dim]'
                }
                
                sig_display = sig_styles.get(finding['significance'], '[dim]BAJA[/dim]')
                
                findings_table.add_row(
                    sig_display,
                    finding['type_display'],
                    finding['file_name'],
                    finding['fingerprint_short'],
                    str(finding['properties_count']),
                    f"{finding['file_size']:,} bytes"
                )
            
            self.console.print(findings_table)
        
        self.console.print()
        self.console.print("[green]✅ Análisis forense completado exitosamente[/green]")
    
    def show_error(self, message):
        """Muestra mensaje de error"""
        self.console.print(f"[red]ERROR: {message}[/red]")
    
    def show_interruption(self):
        """Muestra mensaje de interrupción"""
        self.console.print("\n[red]⚠️  Análisis interrumpido por el usuario[/red]")