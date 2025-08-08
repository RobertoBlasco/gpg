"""
UI Rich para modo SCAN - Solo extracción de metadatos
Responsabilidades:
- Interfaz especializada para escaneo básico
- Mostrar progreso de extracción de metadatos
- Reportes de artefactos encontrados
"""
import platform
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.layout import Layout
from rich.text import Text
from rich.align import Align


class RichScanUI:
    """Interfaz Rich para modo SCAN - Solo metadatos"""
    
    def __init__(self):
        # Configurar console para Windows/Linux
        self.console = Console(
            force_terminal=True,
            width=120,
            legacy_windows=platform.system() == 'Windows'
        )
        self.layout = None
    
    def show_startup_message(self, directory):
        """Muestra mensaje de inicio para modo SCAN"""
        self.console.print(f"[bold green]Scanner Forense PGP - Modo SCAN[/bold green]")
        self.console.print(f"[dim]Extrayendo metadatos de artefactos PGP[/dim]")
        self.console.print(f"Directorio: [cyan]{directory}[/cyan]")
        self.console.print(f"Sistema: [yellow]{platform.system()} {platform.release()}[/yellow]")
        self.console.print()
    
    def create_layout(self):
        """Crea layout para modo SCAN"""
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
    
    def update_display(self, status):
        """Actualiza display con estado actual del scan"""
        if not self.layout:
            return
        
        # Header - Progreso
        header_text = f"🔍 Escaneando: [cyan]{status.get('current_file', '...')[:60]}[/cyan]"
        if len(status.get('current_file', '')) > 60:
            header_text += "..."
        
        self.layout["header"].update(
            Panel(header_text, style="bold blue")
        )
        
        # Stats - Estadísticas de escaneo
        stats_table = Table(show_header=False, box=None, padding=0)
        stats_table.add_column("Metric", style="dim")
        stats_table.add_column("Value", style="bold cyan")
        
        stats_table.add_row("Archivos", f"{status.get('files_processed', 0):,}")
        stats_table.add_row("Artefactos PGP", f"{status.get('pgp_artifacts', 0):,}")
        stats_table.add_row("Trazas", f"{status.get('pgp_traces', 0):,}")
        stats_table.add_row("Errores", f"{status.get('errors', 0):,}")
        stats_table.add_row("Velocidad", f"{status.get('files_per_second', 0):.0f} f/s")
        
        # Significancia breakdown
        significance_counts = status.get('significance_counts', {})
        if significance_counts:
            stats_table.add_row("", "")
            stats_table.add_row("[bold]Significancia:[/bold]", "")
            for level, count in significance_counts.items():
                color = self._get_significance_color(level)
                stats_table.add_row(f"  {level}", f"[{color}]{count}[/{color}]")
        
        self.layout["stats"].update(
            Panel(stats_table, title="📊 Estadísticas SCAN", style="green")
        )
        
        # Findings - Hallazgos recientes  
        findings_table = self._create_findings_table(status.get('recent_findings', []))
        self.layout["findings"].update(
            Panel(findings_table, title="🔎 Artefactos Encontrados", style="yellow")
        )
        
        # Footer
        elapsed = status.get('elapsed_time', 0)
        footer_text = f"⏱️  Tiempo transcurrido: {elapsed:.1f}s"
        if status.get('running'):
            footer_text += " | [green]ESCANEANDO...[/green]"
        else:
            footer_text += " | [blue]COMPLETADO[/blue]"
        
        self.layout["footer"].update(
            Panel(footer_text, style="dim")
        )
    
    def _create_findings_table(self, findings):
        """Crea tabla de hallazgos para modo SCAN"""
        table = Table(show_header=True, box=None)
        table.add_column("Tipo", width=15)
        table.add_column("Archivo", width=25)
        table.add_column("Fingerprint", width=20)
        table.add_column("Sig.", width=8)
        table.add_column("Props", width=6)
        
        # Mostrar últimos 8 hallazgos
        recent = findings[-8:] if len(findings) > 8 else findings
        
        for finding in recent:
            file_type = finding.get('type_display', finding.get('file_type', 'unknown'))
            filename = finding.get('file_name', '')[:25]
            if len(finding.get('file_name', '')) > 25:
                filename += "..."
            
            fingerprint = finding.get('fingerprint_short', 'N/A')
            significance = finding.get('significance', 'BAJA')
            props_count = finding.get('properties_count', 0)
            
            sig_color = self._get_significance_color(significance)
            
            table.add_row(
                f"[cyan]{file_type}[/cyan]",
                filename,
                f"[dim]{fingerprint}[/dim]",
                f"[{sig_color}]{significance}[/{sig_color}]",
                f"[dim]{props_count}[/dim]"
            )
        
        return table
    
    def _get_significance_color(self, significance):
        """Obtiene color para nivel de significancia"""
        colors = {
            'CRÍTICA': 'bold red',
            'ALTA': 'bold yellow', 
            'MEDIA': 'yellow',
            'BAJA': 'dim'
        }
        return colors.get(significance, 'dim')
    
    def show_final_report(self, results):
        """Muestra reporte final para modo SCAN"""
        self.console.print()
        
        # Panel de resumen
        summary = results['summary']
        
        summary_table = Table(show_header=False, box=None, padding=(0, 2))
        summary_table.add_column("Metric", style="bold cyan")
        summary_table.add_column("Value", style="white")
        
        summary_table.add_row("       Tiempo total:", f"{results['elapsed_time']:.1f} segundos   ")
        summary_table.add_row("", "")
        summary_table.add_row("Archivos procesados:", f"{summary['total_files']}              ")
        summary_table.add_row("", "")
        summary_table.add_row("     Artefactos PGP:", f"{summary['pgp_artifacts']}              ")
        summary_table.add_row("", "")
        summary_table.add_row("    Trazas forenses:", f"{summary['pgp_traces']}              ")
        summary_table.add_row("", "")
        summary_table.add_row(" Velocidad promedio:", f"{summary['files_per_second']:.0f} archivos/seg")
        summary_table.add_row("", "")
        summary_table.add_row("            Errores:", f"{summary['errors']}              ")
        
        self.console.print(
            Panel(
                summary_table,
                title="[bold green] ANÁLISIS SCAN COMPLETADO [/bold green]",
                style="green"
            )
        )
        
        # Breakdown por significancia
        if summary.get('significance_breakdown'):
            self._show_significance_breakdown(summary['significance_breakdown'])
        
        # Tabla detallada de artefactos encontrados
        if results['findings']:
            self._show_detailed_findings(results['findings'])
        
        self.console.print("[green]✅ Análisis SCAN completado exitosamente[/green]")
    
    def _show_significance_breakdown(self, significance_breakdown):
        """Muestra breakdown por significancia"""
        self.console.print("\n[italic]Breakdown por Significancia Forense[/italic]")
        
        table = Table(show_header=True, box=None)
        table.add_column("Nivel", style="bold")
        table.add_column("Cantidad", style="cyan")
        table.add_column("Porcentaje", style="dim")
        
        total = sum(significance_breakdown.values())
        
        for level, count in significance_breakdown.items():
            percentage = (count / total * 100) if total > 0 else 0
            color = self._get_significance_color(level)
            
            table.add_row(
                f"[{color}]{level}[/{color}]",
                f"[cyan]{count:8}[/cyan]",
                f"[dim]{percentage:8.1f}%[/dim]"
            )
        
        self.console.print(table)
    
    def _show_detailed_findings(self, findings):
        """Muestra tabla detallada de hallazgos"""
        self.console.print(f"\n[italic]{'Resumen Detallado de Artefactos':^100}[/italic]")
        
        table = Table(show_header=True, box=None)
        table.add_column("Significancia", style="bold")
        table.add_column("Tipo", style="cyan")
        table.add_column("Archivo", width=20)
        table.add_column("Fingerprint", width=20, style="yellow")
        table.add_column("Props", style="dim")
        table.add_column("   Tamaño", style="dim")
        
        for finding in findings:
            significance = finding.get('significance', 'BAJA')
            file_type = finding.get('type_display', finding.get('file_type', 'unknown'))
            filename = finding.get('file_name', '')[:20]
            fingerprint = (finding.get('fingerprint', 'N/A')[:20] + '...' 
                          if finding.get('fingerprint') else 'N/A')
            props_count = finding.get('properties_count', 0)
            file_size = finding.get('file_size', 0)
            
            # Formatear tamaño
            if file_size >= 1024:
                size_str = f"{file_size // 1024:,} KB" if file_size < 1024*1024 else f"{file_size // (1024*1024):,} MB"
            else:
                size_str = f"{file_size} bytes"
            
            sig_color = self._get_significance_color(significance)
            
            table.add_row(
                f"[{sig_color}]{significance}[/{sig_color}]",
                f"[cyan]{file_type}[/cyan]",
                filename,
                f"[yellow]{fingerprint}[/yellow]",
                f"[dim]{props_count:4}[/dim]",
                f"[dim]{size_str:>10}[/dim]"
            )
        
        self.console.print(table)
    
    def show_error(self, message):
        """Muestra mensaje de error"""
        self.console.print(f"[red]ERROR: {message}[/red]")
    
    def show_interruption(self):
        """Muestra mensaje de interrupción"""
        self.console.print("\n[yellow]⚠️ Escaneo SCAN interrumpido por el usuario[/yellow]")