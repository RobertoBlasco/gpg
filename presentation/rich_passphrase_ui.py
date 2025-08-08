"""
UI Rich para modo CHECK-PASSPHRASES - Verificación de passphrases
Responsabilidades:
- Interfaz especializada para verificación de passphrases
- Mostrar progreso de intentos de descifrado
- Reportes de éxitos y fallos de descifrado
- Estadísticas de passphrases probadas
"""
import platform
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.live import Live
from rich.layout import Layout
from rich.text import Text
from rich.align import Align
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn


class RichPassphraseUI:
    """Interfaz Rich para modo CHECK-PASSPHRASES"""
    
    def __init__(self):
        # Configurar console para Windows/Linux
        self.console = Console(
            force_terminal=True,
            width=120,
            legacy_windows=platform.system() == 'Windows'
        )
        self.layout = None
    
    def show_startup_message(self, directory, passphrase_file):
        """Muestra mensaje de inicio para modo CHECK-PASSPHRASES"""
        self.console.print(f"[bold green]Scanner Forense PGP - Modo CHECK-PASSPHRASES[/bold green]")
        self.console.print(f"[dim]Verificando passphrases contra artefactos PGP[/dim]")
        self.console.print(f"Directorio: [cyan]{directory}[/cyan]")
        self.console.print(f"Passphrases: [magenta]{passphrase_file}[/magenta]")
        self.console.print(f"Sistema: [yellow]{platform.system()} {platform.release()}[/yellow]")
        self.console.print()
    
    def create_layout(self):
        """Crea layout para modo CHECK-PASSPHRASES con espacio para reporte final"""
        layout = Layout()
        
        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="main", ratio=1),
            Layout(name="footer", size=3)
        )
        
        layout["main"].split_row(
            Layout(name="stats", ratio=1),
            Layout(name="right_panel", ratio=2)
        )
        
        # Panel derecho dividido en dos: resultados arriba (grande), reporte final abajo (pequeño)
        layout["right_panel"].split_column(
            Layout(name="results", ratio=3),
            Layout(name="final_report", ratio=1)
        )
        
        # Inicialmente ocultar el panel de reporte final
        layout["final_report"].update("")
        
        self.layout = layout
        return layout
    
    def update_display(self, status):
        """Actualiza display con estado actual del check de passphrases"""
        if not self.layout:
            return
        
        # Header - Progreso
        current_file = status.get('current_file', '...')
        header_text = f"🔐 Verificando: [cyan]{current_file[:55]}[/cyan]"
        if len(current_file) > 55:
            header_text += "..."
        
        self.layout["header"].update(
            Panel(header_text, style="bold magenta")
        )
        
        # Stats - Estadísticas de verificación
        stats_table = Table(show_header=False, box=None, padding=0)
        stats_table.add_column("Metric", style="dim")
        stats_table.add_column("Value", style="bold cyan")
        
        stats_table.add_row("Archivos", f"{status.get('files_processed', 0):,}")
        stats_table.add_row("Artefactos PGP", f"{status.get('pgp_artifacts', 0):,}")
        stats_table.add_row("Verificaciones", f"{status.get('pgp_traces', 0):,}")
        stats_table.add_row("Errores", f"{status.get('errors', 0):,}")
        stats_table.add_row("Velocidad", f"{status.get('files_per_second', 0):.0f} f/s")
        
        # Estadísticas de descifrado
        stats_table.add_row("", "")
        stats_table.add_row("[bold green]Descifrados:[/bold green]", "")
        decryption_stats = self._get_decryption_stats(status.get('recent_findings', []))
        stats_table.add_row("  Exitosos", f"[green]{decryption_stats['successful']}[/green]")
        stats_table.add_row("  Fallidos", f"[red]{decryption_stats['failed']}[/red]")
        stats_table.add_row("  Sin intentar", f"[dim]{decryption_stats['not_attempted']}[/dim]")
        
        # Significancia breakdown
        significance_counts = status.get('significance_counts', {})
        if significance_counts:
            stats_table.add_row("", "")
            stats_table.add_row("[bold]Significancia:[/bold]", "")
            for level, count in significance_counts.items():
                color = self._get_significance_color(level)
                stats_table.add_row(f"  {level}", f"[{color}]{count}[/{color}]")
        
        self.layout["stats"].update(
            Panel(stats_table, title="Estadísticas PASSPHRASE", style="magenta")
        )
        
        # Results - Resultados de verificación
        results_table = self._create_results_table(status.get('recent_findings', []))
        self.layout["results"].update(
            Panel(results_table, title="Resultados de Verificación", style="yellow")
        )
        
        # Footer
        elapsed = status.get('elapsed_time', 0)
        footer_text = f"Tiempo transcurrido: {elapsed:.1f}s"
        if status.get('running'):
            footer_text += " | [magenta]VERIFICANDO PASSPHRASES...[/magenta]"
        else:
            footer_text += " | [blue]VERIFICACIÓN COMPLETADA[/blue]"
        
        self.layout["footer"].update(
            Panel(footer_text, style="dim")
        )
    
    def _get_decryption_stats(self, findings):
        """Calcula estadísticas de descifrado"""
        successful = 0
        failed = 0
        not_attempted = 0
        
        for finding in findings:
            props = finding.get('properties', {})
            if props.get('decryption_attempted'):
                if props.get('decryption_success'):
                    successful += 1
                else:
                    failed += 1
            else:
                not_attempted += 1
        
        return {
            'successful': successful,
            'failed': failed,
            'not_attempted': not_attempted
        }
    
    def _create_results_table(self, findings):
        """Crea tabla de resultados para modo CHECK-PASSPHRASES"""
        table = Table(show_header=True, box=None)
        table.add_column("Tipo", width=12)
        table.add_column("Archivo", width=15)
        table.add_column("Estado", width=10)
        table.add_column("Passphrase", width=12)
        table.add_column("Fingerprint", width=15)
        table.add_column("Sig.", width=6)
        
        # Mostrar últimos 8 hallazgos
        recent = findings[-8:] if len(findings) > 8 else findings
        
        for finding in recent:
            file_type = finding.get('type_display', finding.get('file_type', 'unknown'))
            filename = finding.get('file_name', '')[:15]
            if len(finding.get('file_name', '')) > 15:
                filename += "..."
            
            props = finding.get('properties', {})
            
            # Estado de descifrado
            if props.get('decryption_attempted'):
                if props.get('decryption_success'):
                    status = "[green]DESCIFRADO[/green]"
                    passphrase = props.get('used_passphrase', 'N/A')[:12]
                else:
                    status = "[red]FALLO[/red]"
                    passphrase = "[dim]N/A[/dim]"
            else:
                status = "[dim]NO APLICABLE[/dim]"
                passphrase = "[dim]N/A[/dim]"
            
            # Fingerprint
            fingerprint = finding.get('fingerprint', 'N/A')
            if fingerprint and fingerprint != 'N/A':
                fingerprint_display = fingerprint[:15] + "..." if len(fingerprint) > 15 else fingerprint
            else:
                fingerprint_display = "[dim]N/A[/dim]"
            
            significance = finding.get('significance', 'BAJA')
            sig_color = self._get_significance_color(significance)
            
            table.add_row(
                f"[cyan]{file_type}[/cyan]",
                filename,
                status,
                passphrase,
                f"[dim]{fingerprint_display}[/dim]",
                f"[{sig_color}]{significance}[/{sig_color}]"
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
        """Muestra reporte final para modo CHECK-PASSPHRASES"""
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
        summary_table.add_row("    Verificaciones:", f"{summary['pgp_traces']}              ")
        summary_table.add_row("", "")
        summary_table.add_row(" Velocidad promedio:", f"{summary['files_per_second']:.0f} archivos/seg")
        summary_table.add_row("", "")
        summary_table.add_row("            Errores:", f"{summary['errors']}              ")
        
        self.console.print(
            Panel(
                summary_table,
                title="[bold green] VERIFICACIÓN PASSPHRASES COMPLETADA [/bold green]",
                style="magenta"
            )
        )
        
        # Estadísticas de descifrado
        decryption_stats = self._get_decryption_stats(results['findings'])
        self._show_decryption_summary(decryption_stats)
        
        # Breakdown por significancia
        if summary.get('significance_breakdown'):
            self._show_significance_breakdown(summary['significance_breakdown'])
        
        # Tabla detallada de resultados
        if results['findings']:
            self._show_detailed_results(results['findings'])
        
        # Mostrar passphrases exitosas
        self._show_successful_passphrases(results['findings'])
        
        self.console.print("[green]Verificación de passphrases completada exitosamente[/green]")
    
    def _show_decryption_summary(self, decryption_stats):
        """Muestra resumen de descifrado"""
        self.console.print("\n[italic]Resumen de Verificación de Passphrases[/italic]")
        
        table = Table(show_header=True, box=None)
        table.add_column("Estado", style="bold")
        table.add_column("Cantidad", style="cyan")
        table.add_column("Porcentaje", style="dim")
        
        total = sum(decryption_stats.values())
        
        # Exitosos
        successful = decryption_stats['successful']
        success_pct = (successful / total * 100) if total > 0 else 0
        table.add_row(
            "[green]DESCIFRADOS[/green]",
            f"[cyan]{successful:8}[/cyan]",
            f"[dim]{success_pct:8.1f}%[/dim]"
        )
        
        # Fallidos
        failed = decryption_stats['failed']
        failed_pct = (failed / total * 100) if total > 0 else 0
        table.add_row(
            "[red]FALLIDOS[/red]",
            f"[cyan]{failed:8}[/cyan]",
            f"[dim]{failed_pct:8.1f}%[/dim]"
        )
        
        # No aplicables
        not_attempted = decryption_stats['not_attempted']
        na_pct = (not_attempted / total * 100) if total > 0 else 0
        table.add_row(
            "[dim]NO APLICABLES[/dim]",
            f"[cyan]{not_attempted:8}[/cyan]",
            f"[dim]{na_pct:8.1f}%[/dim]"
        )
        
        self.console.print(table)
    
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
    
    def _show_detailed_results(self, findings):
        """Muestra tabla detallada de resultados"""
        self.console.print(f"\n[italic]{'Resumen Detallado de Verificaciones':^100}[/italic]")
        
        table = Table(show_header=True, box=None)
        table.add_column("Significancia", style="bold")
        table.add_column("Tipo", style="cyan")
        table.add_column("Archivo", width=20)
        table.add_column("Estado Descifrado", width=15)
        table.add_column("Passphrase Usada", width=15)
        table.add_column("   Tamaño", style="dim")
        
        for finding in findings:
            significance = finding.get('significance', 'BAJA')
            file_type = finding.get('type_display', finding.get('file_type', 'unknown'))
            filename = finding.get('file_name', '')[:20]
            props = finding.get('properties', {})
            file_size = finding.get('file_size', 0)
            
            # Estado de descifrado
            if props.get('decryption_attempted'):
                if props.get('decryption_success'):
                    decrypt_status = "[green]DESCIFRADO[/green]"
                    passphrase = props.get('used_passphrase', 'N/A')[:15]
                else:
                    decrypt_status = "[red]FALLO[/red]"
                    passphrase = "[dim]N/A[/dim]"
            else:
                decrypt_status = "[dim]NO APLICABLE[/dim]"
                passphrase = "[dim]N/A[/dim]"
            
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
                decrypt_status,
                passphrase,
                f"[dim]{size_str:>10}[/dim]"
            )
        
        self.console.print(table)
    
    def _show_successful_passphrases(self, findings):
        """Muestra passphrases que funcionaron"""
        successful_passphrases = set()
        
        for finding in findings:
            props = finding.get('properties', {})
            if props.get('decryption_success') and props.get('used_passphrase'):
                successful_passphrases.add(props['used_passphrase'])
        
        if successful_passphrases:
            self.console.print("\n[italic]Passphrases Exitosas Encontradas[/italic]")
            
            table = Table(show_header=True, box=None)
            table.add_column("Passphrase", style="green bold")
            table.add_column("Tipo", style="dim")
            
            for passphrase in sorted(successful_passphrases):
                table.add_row(f"[green]{passphrase}[/green]", "[dim]Encontrada[/dim]")
            
            self.console.print(table)
            self.console.print(f"[bold green]{len(successful_passphrases)} passphrase(s) funcional(es) encontrada(s)[/bold green]")
    
    def show_error(self, message):
        """Muestra mensaje de error"""
        self.console.print(f"[red]ERROR: {message}[/red]")
    
    def show_interruption(self):
        """Muestra mensaje de interrupción"""
        self.console.print("\n[yellow]Verificación de passphrases interrumpida por el usuario[/yellow]")
    
    def update_display_with_final_report(self, status):
        """Actualiza display con reporte final integrado en panel separado"""
        if not self.layout:
            return
        
        scan_results = status.get('scan_results', {})
        
        # Header - Completado
        self.layout["header"].update(
            Panel("🎉 [bold green]VERIFICACIÓN DE PASSPHRASES COMPLETADA[/bold green]", style="bold green")
        )
        
        # Stats - Mantener las estadísticas PASSPHRASE normales (NO cambiar a resumen final)
        # El panel de stats mantiene su función original de mostrar estadísticas en tiempo real
        
        # Results - Mantener los últimos resultados en el panel superior
        # (no cambiar este panel, mantener los resultados de verificación)
        
        # Final Report - Panel inferior compacto con estadísticas generales y conteo por tipos
        final_report_content = self._create_final_summary_display(scan_results.get('findings', []), scan_results)
        self.layout["final_report"].update(
            Panel(final_report_content, title="RESUMEN FINAL", style="bold blue")
        )
    
    def _create_final_results_display(self, findings):
        """Crea display final con passphrases exitosas"""
        # Obtener passphrases exitosas
        successful_passphrases = {}
        successful_files = []
        
        for finding in findings:
            props = finding.get('properties', {})
            if props.get('decryption_success') and props.get('used_passphrase'):
                passphrase = props['used_passphrase']
                filename = finding.get('file_name', 'unknown')
                
                if passphrase not in successful_passphrases:
                    successful_passphrases[passphrase] = []
                successful_passphrases[passphrase].append(filename)
                
                successful_files.append({
                    'file': filename,
                    'passphrase': passphrase,
                    'type': finding.get('type_display', 'unknown')
                })
        
        if not successful_passphrases:
            return Text("No se encontraron passphrases exitosas", style="dim italic")
        
        # Crear tabla de resultados exitosos
        table = Table(show_header=True, box=None)
        table.add_column("Passphrase Exitosa", style="bold green", width=30)
        table.add_column("Archivos Descifrados", style="cyan", width=25)
        table.add_column("Tipo", style="yellow", width=15)
        
        for passphrase, files in successful_passphrases.items():
            # Mostrar passphrase (truncar si es muy larga)
            display_passphrase = passphrase[:30] + "..." if len(passphrase) > 30 else passphrase
            
            # Mostrar archivos descifrados
            files_display = ", ".join(files[:3])  # Mostrar hasta 3 archivos
            if len(files) > 3:
                files_display += f" (+{len(files)-3} más)"
            
            # Obtener tipo del primer archivo con esta passphrase
            file_type = "mixed"
            for sf in successful_files:
                if sf['passphrase'] == passphrase:
                    file_type = sf['type']
                    break
            
            table.add_row(
                f"[bold green]{display_passphrase}[/bold green]",
                f"[cyan]{files_display}[/cyan]",
                f"[yellow]{file_type}[/yellow]"
            )
        
        return table
    
    def _create_final_summary_display(self, findings, scan_results):
        """Crea resumen compacto con estadísticas generales y descifrado por tipos"""
        # Obtener datos del resumen general
        summary = scan_results.get('summary', {})
        elapsed_time = scan_results.get('elapsed_time', 0)
        
        # Contar tipos de artefactos descifrados exitosamente
        secret_keys_count = 0
        messages_count = 0
        keyrings_count = 0
        
        for finding in findings:
            props = finding.get('properties', {})
            if props.get('decryption_success'):
                file_type = finding.get('file_type', '')
                
                if file_type == 'secret_key':
                    secret_keys_count += 1
                elif file_type == 'message':
                    messages_count += 1
                elif file_type == 'keyring':
                    keyrings_count += 1
        
        # Crear tabla compacta con estadísticas generales y conteos
        table = Table(show_header=False, box=None, padding=0)
        table.add_column("Tipo", style="bold cyan", width=20)
        table.add_column("Valor", style="bold white", width=12)
        table.add_column("Estado", style="dim", width=15)
        
        # Primero las estadísticas generales
        table.add_row(
            "Tiempo Total:",
            f"[bold white]{elapsed_time:.1f}s[/bold white]",
            "[dim]Completado[/dim]"
        )
        
        table.add_row(
            "Archivos Analizados:",
            f"[bold white]{summary.get('total_files', 0):,}[/bold white]",
            "[dim]Procesados[/dim]"
        )
        
        # Separador
        table.add_row("", "", "")
        
        # Luego el descifrado por tipos
        table.add_row(
            "Claves Secretas:",
            f"[bold green]{secret_keys_count}[/bold green]",
            "[green]✓ Descifradas[/green]" if secret_keys_count > 0 else "[dim]- Sin descifrar[/dim]"
        )
        
        table.add_row(
            "Mensajes:",
            f"[bold green]{messages_count}[/bold green]",
            "[green]✓ Descifrados[/green]" if messages_count > 0 else "[dim]- Sin descifrar[/dim]"
        )
        
        table.add_row(
            "Keyrings:",
            f"[bold green]{keyrings_count}[/bold green]",
            "[green]✓ Descifrados[/green]" if keyrings_count > 0 else "[dim]- Sin descifrar[/dim]"
        )
        
        return table
    
    def update_footer_for_exit(self):
        """Actualiza el footer con instrucciones de salida"""
        if self.layout:
            from rich.panel import Panel
            self.layout["footer"].update(
                Panel(
                    "Verificación completada | [green]ENTER[/green] para salir o [yellow]Ctrl+C[/yellow] para terminar",
                    style="bold blue"
                )
            )