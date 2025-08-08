"""
Coordinador de Escaneo - Orquestación entre capas
Responsabilidades:
- Coordinar business y presentation
- Manejar threading
- Gestionar flujo de la aplicación
"""
import time
import threading
from pathlib import Path
from rich.console import Console

from .scanner import ForensicPGPScanner
from presentation.rich_scan_ui import RichScanUI
from presentation.rich_passphrase_ui import RichPassphraseUI


class ScanCoordinator:
    """Coordinador entre lógica de negocio y presentación"""
    
    def __init__(self, config=None):
        self.config = config or {}
        self.scanner = ForensicPGPScanner(config)  # Pasar config al scanner
        
        # Seleccionar UI según el modo
        mode = config.get('mode', 'scan')
        if mode == 'check-passphrases':
            self.ui = RichPassphraseUI()
        else:
            self.ui = RichScanUI()
        
        self.scanner_thread = None
        self.scan_results = None
    
    def start_scan(self, directory):
        """Inicia escaneo con interfaz en tiempo real"""
        directory_path = Path(directory)
        
        if not directory_path.exists():
            self.ui.show_error(f"Directorio no existe: {directory}")
            return False
        
        # Mostrar mensaje inicial según el modo
        mode = self.config.get('mode', 'scan')
        if mode == 'check-passphrases':
            passphrase_file = self.config.get('passphrase_file', 'N/A')
            self.ui.show_startup_message(directory_path, passphrase_file)
        else:
            self.ui.show_startup_message(directory_path)
        time.sleep(1)
        
        # Crear layout
        layout = self.ui.create_layout()
        
        # Iniciar scanner en thread separado
        self.scanner_thread = threading.Thread(
            target=self._run_scanner,
            args=(directory_path,),
            daemon=True
        )
        self.scanner_thread.start()
        
        # Live display con actualizaciones
        mode = self.config.get('mode', 'scan')
        
        try:
            with self.ui.live_display(layout) as live:
                # Fase 1: Escaneo normal
                while self.scanner.running or self.scanner_thread.is_alive():
                    # Obtener estado actual del scanner
                    status = self.scanner.get_current_status()
                    
                    # Actualizar UI
                    self.ui.update_display(status)
                    
                    # Pausa para no saturar
                    time.sleep(0.25)
                
                # Esperar que termine el scanner
                if self.scanner_thread.is_alive():
                    self.scanner_thread.join(timeout=5)
                
                # Fase 2: Reporte final según el modo
                if self.scan_results:
                    if mode == 'check-passphrases':
                        # Mostrar reporte integrado manteniendo live activo
                        final_status = self.scanner.get_current_status()
                        final_status['scan_completed'] = True
                        final_status['scan_results'] = self.scan_results
                        
                        # Actualizar UI con reporte final integrado
                        self.ui.update_display_with_final_report(final_status)
                        
                        # Actualizar footer para salir
                        if hasattr(self.ui, 'update_footer_for_exit'):
                            self.ui.update_footer_for_exit()
                        
                        # Esperar interacción del usuario DENTRO del live context
                        self._wait_for_user_input()
                        
                    else:
                        # Última actualización normal para modo scan
                        final_status = self.scanner.get_current_status()
                        self.ui.update_display(final_status)
                
        except KeyboardInterrupt:
            self.scanner.stop_scan()
            self.ui.show_interruption()
        
        # Mostrar reporte final solo para modo scan (fuera del live)
        if self.scan_results and mode == 'scan':
            self.ui.show_final_report(self.scan_results)
            return True
        
        return bool(self.scan_results)
    
    def _run_scanner(self, directory):
        """Ejecuta el scanner en thread separado"""
        try:
            self.scan_results = self.scanner.start_scan(directory)
        except Exception as e:
            self.ui.show_error(f"Error durante escaneo: {e}")
            self.scan_results = None
    
    def get_scan_results(self):
        """Obtiene resultados del último escaneo"""
        return self.scan_results
    
    def _wait_for_user_input(self):
        """Espera interacción del usuario dentro del live context"""
        try:
            # Esperar ENTER con timeout y manejo de errores
            import sys
            
            if sys.stdin.isatty():
                try:
                    input()  # Esperar ENTER solo si hay terminal interactiva
                except (EOFError, KeyboardInterrupt):
                    pass
            else:
                # Si no hay terminal interactiva, esperar un poco y continuar
                time.sleep(2)
                
        except Exception:
            # En cualquier error, esperar un poco y continuar
            time.sleep(1)


class LiveDisplayContext:
    """Context manager para live display"""
    
    def __init__(self, ui, layout):
        self.ui = ui
        self.layout = layout
        self.live = None
    
    def __enter__(self):
        from rich.live import Live
        self.live = Live(self.layout, refresh_per_second=4, screen=True)
        self.live.__enter__()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.live:
            self.live.__exit__(exc_type, exc_val, exc_tb)


# Monkey patch para agregar live_display a las UIs
def live_display(self, layout):
    return LiveDisplayContext(self, layout)

# Aplicar a ambas UIs
RichScanUI.live_display = live_display
RichPassphraseUI.live_display = live_display