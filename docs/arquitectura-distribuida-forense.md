# Arquitectura Distribuida para Análisis Forense

## Introducción

Este documento describe la arquitectura distribuida propuesta para el análisis forense de imágenes digitales, con enfoque específico en artefactos PGP. La arquitectura está diseñada para máxima compatibilidad, escalabilidad y separación de responsabilidades.

## Arquitectura General

### Diagrama de Capas

```
┌─────────────────────────────────────────────────────────────────┐
│                    CAPA DE APLICACIÓN                          │
├─────────────────────────────────────────────────────────────────┤
│  • Aplicación PGP Analyzer                                     │
│  • Web UI / CLI Tools                                          │
│  • Otros análisis forenses                                     │
└──────────────────┬──────────────────────────────────────────────┘
                   │ HTTP REST API
┌─────────────────────────────────────────────────────────────────┐
│                 CAPA DE ORQUESTACIÓN                           │
├─────────────────────────────────────────────────────────────────┤
│  • Forensic Gateway (Load Balancer)                            │
│  • Case Management                                             │
│  • Authentication & Authorization                              │
│  • Job Queue (Redis/RabbitMQ)                                  │
└──────────────────┬──────────────────────────────────────────────┘
                   │ Internal API
┌─────────────────────────────────────────────────────────────────┐
│              CAPA DE SERVICIOS FORENSES                        │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐│
│  │Mount Service│ │File Service │ │Index Service│ │Cache Service││
│  │(E01/DD/AFF) │ │(Content API)│ │(Metadata)   │ │(Hot Files)  ││
│  └─────────────┘ └─────────────┘ └─────────────┘ └─────────────┘│
└──────────────────┬──────────────────────────────────────────────┘
                   │ Direct File Access
┌─────────────────────────────────────────────────────────────────┐
│                CAPA DE INFRAESTRUCTURA                         │
├─────────────────────────────────────────────────────────────────┤
│  • Linux Forensic Workstations (SIFT/Ubuntu)                  │
│  • Shared Storage (NFS/CIFS)                                   │
│  • Evidence Repository                                         │
└─────────────────────────────────────────────────────────────────┘
```

## Ventajas de la Arquitectura Distribuida

### 1. Máxima Compatibilidad
- **Formatos soportados**: E01, DD, AFF, VMDK, VHD, y más
- **Sistemas de archivos**: NTFS, ext4, HFS+, APFS, FAT32, XFS, Btrfs
- **Herramientas maduras**: The Sleuth Kit, libewf, ewf-tools (20+ años de desarrollo)

### 2. Escalabilidad
- **Múltiples casos simultáneos**: Cada caso en su propia estación
- **Balanceador de carga**: Distribución automática de trabajo
- **Recursos dedicados**: CPU/RAM por estación independiente

### 3. Separación de Responsabilidades
- **Montaje**: Estaciones Linux especializadas
- **Análisis**: Servicios de aplicación independientes
- **Orchestración**: Gateway centralizado
- **Almacenamiento**: Repositorio de evidencias compartido

### 4. Robustez y Confiabilidad
- **Herramientas probadas**: Usadas por fuerzas policiales mundialmente
- **Aislamiento**: Fallos en una estación no afectan otras
- **Redundancia**: Múltiples estaciones disponibles

## Implementación por Fases

### Fase 1: Core Infrastructure (MVP)

#### 1.1 Forensic Mount Service

```python
class ForensicMountService:
    """Servicio base de montaje de imágenes"""
    
    def __init__(self, workstation_id, logger=None):
        self.workstation_id = workstation_id
        self.logger = logger
        self.mounted_cases = {}
    
    def mount_image(self, image_path, case_id, mount_options={}):
        """
        Monta imagen y registra en catálogo
        
        Args:
            image_path: Ruta a la imagen forense
            case_id: Identificador único del caso
            mount_options: Opciones específicas de montaje
            
        Returns:
            dict: Información del montaje realizado
        """
        try:
            # Detección automática del tipo de imagen
            image_type = self._detect_image_type(image_path)
            
            # Crear punto de montaje
            mount_point = f"/mnt/forensic/{case_id}"
            os.makedirs(mount_point, exist_ok=True)
            
            # Ejecutar montaje según tipo
            success = self._mount_by_type(image_path, mount_point, image_type)
            
            if success:
                self.mounted_cases[case_id] = {
                    'image_path': image_path,
                    'mount_point': mount_point,
                    'image_type': image_type,
                    'mounted_at': datetime.now().isoformat(),
                    'filesystem_info': self._get_filesystem_info(mount_point)
                }
                
            return {
                'status': 'success' if success else 'error',
                'case_id': case_id,
                'mount_point': mount_point if success else None,
                'image_type': image_type
            }
            
        except Exception as e:
            self.logger.error(f"Error montando imagen {image_path}: {e}")
            return {'status': 'error', 'message': str(e)}
    
    def _detect_image_type(self, image_path):
        """Detecta automáticamente el tipo de imagen forense"""
        # Usar comando 'file' para detección
        result = subprocess.run(['file', '-b', image_path], 
                              capture_output=True, text=True)
        file_output = result.stdout.lower()
        
        if 'expert witness' in file_output or 'encase' in file_output:
            return 'e01'
        elif 'aff' in file_output:
            return 'aff'
        elif 'vmware' in file_output or 'vmdk' in file_output:
            return 'vmdk'
        else:
            return 'raw'
    
    def _mount_by_type(self, image_path, mount_point, image_type):
        """Monta imagen según su tipo"""
        mount_commands = {
            'e01': ['ewfmount', image_path, mount_point],
            'aff': ['affuse', image_path, mount_point],
            'vmdk': ['vmware-mount', image_path, mount_point],
            'raw': ['mount', '-o', 'loop,ro', image_path, mount_point]
        }
        
        cmd = mount_commands.get(image_type, mount_commands['raw'])
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        return result.returncode == 0
    
    def get_filesystem_info(self, case_id):
        """Obtiene información del sistema de archivos"""
        if case_id not in self.mounted_cases:
            return None
            
        case_info = self.mounted_cases[case_id]
        return case_info.get('filesystem_info')
    
    def list_files(self, case_id, path="/", recursive=False, max_depth=5):
        """Lista archivos en ruta específica"""
        if case_id not in self.mounted_cases:
            return None
            
        mount_point = self.mounted_cases[case_id]['mount_point']
        full_path = os.path.join(mount_point, path.lstrip('/'))
        
        files = []
        try:
            if recursive:
                for root, dirs, filenames in os.walk(full_path):
                    # Controlar profundidad para evitar loops infinitos
                    depth = root[len(full_path):].count(os.sep)
                    if depth >= max_depth:
                        dirs[:] = []  # No continuar más profundo
                        
                    for filename in filenames:
                        file_path = os.path.join(root, filename)
                        relative_path = os.path.relpath(file_path, mount_point)
                        files.append(self._get_file_info(file_path, relative_path))
            else:
                for item in os.listdir(full_path):
                    item_path = os.path.join(full_path, item)
                    relative_path = os.path.relpath(item_path, mount_point)
                    files.append(self._get_file_info(item_path, relative_path))
                    
        except Exception as e:
            self.logger.error(f"Error listando archivos en {path}: {e}")
            
        return files
    
    def _get_file_info(self, full_path, relative_path):
        """Obtiene información básica de un archivo"""
        try:
            stat = os.stat(full_path)
            return {
                'path': relative_path,
                'size': stat.st_size,
                'is_directory': os.path.isdir(full_path),
                'modified_time': datetime.fromtimestamp(stat.st_mtime).isoformat(),
                'accessed_time': datetime.fromtimestamp(stat.st_atime).isoformat(),
                'created_time': datetime.fromtimestamp(stat.st_ctime).isoformat(),
                'permissions': oct(stat.st_mode)[-3:],
                'uid': stat.st_uid,
                'gid': stat.st_gid
            }
        except:
            return {
                'path': relative_path,
                'error': 'Cannot access file info'
            }
    
    def unmount_case(self, case_id):
        """Desmonta caso específico"""
        if case_id not in self.mounted_cases:
            return False
            
        mount_point = self.mounted_cases[case_id]['mount_point']
        
        # Intentar desmontaje
        result = subprocess.run(['fusermount', '-u', mount_point], 
                              capture_output=True, text=True)
        
        if result.returncode == 0:
            # Limpiar directorio de montaje
            os.rmdir(mount_point)
            del self.mounted_cases[case_id]
            return True
        
        return False
```

#### 1.2 File Content Service

```python
class ForensicFileService:
    """Servicio de acceso a contenido de archivos"""
    
    def __init__(self, mount_service, cache_service=None, logger=None):
        self.mount_service = mount_service
        self.cache_service = cache_service
        self.logger = logger
    
    def get_file_content(self, case_id, file_path):
        """
        Obtiene contenido completo de archivo
        
        Args:
            case_id: ID del caso
            file_path: Ruta relativa del archivo
            
        Returns:
            bytes: Contenido del archivo o None si error
        """
        try:
            # Verificar si está en cache
            cache_key = f"{case_id}:{file_path}"
            if self.cache_service:
                cached_content = self.cache_service.get(cache_key)
                if cached_content:
                    return cached_content
            
            # Obtener ruta completa
            case_info = self.mount_service.mounted_cases.get(case_id)
            if not case_info:
                self.logger.error(f"Caso {case_id} no montado")
                return None
            
            full_path = os.path.join(case_info['mount_point'], file_path.lstrip('/'))
            
            # Leer archivo
            with open(full_path, 'rb') as f:
                content = f.read()
            
            # Guardar en cache si es pequeño (< 10MB)
            if self.cache_service and len(content) < 10 * 1024 * 1024:
                self.cache_service.set(cache_key, content, timeout=3600)  # 1 hora
            
            return content
            
        except Exception as e:
            self.logger.error(f"Error leyendo archivo {file_path}: {e}")
            return None
    
    def get_file_header(self, case_id, file_path, bytes_count=64):
        """
        Obtiene primeros N bytes (para filtros)
        
        Args:
            case_id: ID del caso
            file_path: Ruta relativa del archivo
            bytes_count: Número de bytes a leer
            
        Returns:
            bytes: Primeros bytes del archivo
        """
        try:
            case_info = self.mount_service.mounted_cases.get(case_id)
            if not case_info:
                return None
            
            full_path = os.path.join(case_info['mount_point'], file_path.lstrip('/'))
            
            with open(full_path, 'rb') as f:
                header = f.read(bytes_count)
            
            return header
            
        except Exception as e:
            self.logger.error(f"Error leyendo header de {file_path}: {e}")
            return None
    
    def get_file_metadata(self, case_id, file_path):
        """
        Obtiene metadatos forenses completos
        
        Args:
            case_id: ID del caso
            file_path: Ruta relativa del archivo
            
        Returns:
            dict: Metadatos forenses del archivo
        """
        try:
            case_info = self.mount_service.mounted_cases.get(case_id)
            if not case_info:
                return None
            
            full_path = os.path.join(case_info['mount_point'], file_path.lstrip('/'))
            
            # Obtener stat básico
            stat = os.stat(full_path)
            
            # Metadatos básicos
            metadata = {
                'file_path': file_path,
                'size': stat.st_size,
                'timestamps': {
                    'modified': datetime.fromtimestamp(stat.st_mtime).isoformat(),
                    'accessed': datetime.fromtimestamp(stat.st_atime).isoformat(),
                    'created': datetime.fromtimestamp(stat.st_ctime).isoformat(),
                },
                'permissions': {
                    'mode': oct(stat.st_mode),
                    'uid': stat.st_uid,
                    'gid': stat.st_gid,
                },
                'case_id': case_id,
                'source_image': case_info['image_path']
            }
            
            # Información adicional con herramientas forenses
            try:
                # Usar istat de Sleuth Kit para más detalles
                result = subprocess.run([
                    'istat', 
                    case_info['mount_point'], 
                    str(stat.st_ino)
                ], capture_output=True, text=True)
                
                if result.returncode == 0:
                    metadata['forensic_details'] = self._parse_istat_output(result.stdout)
                    
            except Exception as e:
                self.logger.debug(f"No se pudo obtener detalles forenses: {e}")
            
            return metadata
            
        except Exception as e:
            self.logger.error(f"Error obteniendo metadatos de {file_path}: {e}")
            return None
    
    def _parse_istat_output(self, istat_output):
        """Parsea salida del comando istat"""
        details = {}
        lines = istat_output.split('\n')
        
        for line in lines:
            if ':' in line:
                key, value = line.split(':', 1)
                details[key.strip()] = value.strip()
        
        return details
    
    def stream_file_content(self, case_id, file_path, chunk_size=8192):
        """
        Stream de contenido para archivos grandes
        
        Args:
            case_id: ID del caso
            file_path: Ruta relativa del archivo
            chunk_size: Tamaño de chunk en bytes
            
        Yields:
            bytes: Chunks del archivo
        """
        try:
            case_info = self.mount_service.mounted_cases.get(case_id)
            if not case_info:
                return
            
            full_path = os.path.join(case_info['mount_point'], file_path.lstrip('/'))
            
            with open(full_path, 'rb') as f:
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk
                    
        except Exception as e:
            self.logger.error(f"Error streaming archivo {file_path}: {e}")
```

### Fase 2: Gateway y Orquestación

#### 2.1 Forensic Gateway (FastAPI)

```python
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import Optional, List
import asyncio
from datetime import datetime

app = FastAPI(
    title="Forensic Analysis Gateway",
    description="API Gateway para análisis forense distribuido",
    version="1.0.0"
)

class MountRequest(BaseModel):
    image_path: str
    case_id: str
    image_type: str = "auto"
    mount_options: dict = {}

class FileListRequest(BaseModel):
    path: str = "/"
    recursive: bool = False
    max_depth: int = 5

class CaseInfo(BaseModel):
    case_id: str
    status: str
    image_path: str
    mount_point: Optional[str]
    mounted_at: Optional[str]
    filesystem_info: Optional[dict]

# Simulación de servicios (en implementación real serían servicios remotos)
mount_services = {}  # workstation_id -> ForensicMountService
file_services = {}   # workstation_id -> ForensicFileService

@app.post("/api/v1/cases/{case_id}/mount", response_model=dict)
async def mount_image(case_id: str, request: MountRequest):
    """
    Endpoint para montar imagen forense
    
    Selecciona automáticamente la estación de trabajo disponible
    y monta la imagen especificada.
    """
    try:
        # Seleccionar estación de trabajo disponible
        workstation_id = await _select_available_workstation()
        
        if not workstation_id:
            raise HTTPException(
                status_code=503, 
                detail="No hay estaciones de trabajo disponibles"
            )
        
        # Montar imagen en la estación seleccionada
        mount_service = mount_services[workstation_id]
        result = mount_service.mount_image(
            request.image_path, 
            case_id, 
            request.mount_options
        )
        
        if result['status'] == 'success':
            return {
                'case_id': case_id,
                'status': 'mounted',
                'workstation_id': workstation_id,
                'mount_point': result['mount_point'],
                'image_type': result['image_type'],
                'mounted_at': datetime.now().isoformat()
            }
        else:
            raise HTTPException(
                status_code=500,
                detail=f"Error montando imagen: {result.get('message', 'Unknown error')}"
            )
            
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/v1/cases/{case_id}/info", response_model=CaseInfo)
async def get_case_info(case_id: str):
    """Obtiene información del caso"""
    
    # Buscar caso en todas las estaciones
    for workstation_id, mount_service in mount_services.items():
        if case_id in mount_service.mounted_cases:
            case_data = mount_service.mounted_cases[case_id]
            return CaseInfo(
                case_id=case_id,
                status="mounted",
                image_path=case_data['image_path'],
                mount_point=case_data['mount_point'],
                mounted_at=case_data['mounted_at'],
                filesystem_info=case_data['filesystem_info']
            )
    
    raise HTTPException(status_code=404, detail="Caso no encontrado")

@app.post("/api/v1/cases/{case_id}/files/list")
async def list_files(case_id: str, request: FileListRequest):
    """Endpoint para listar archivos"""
    
    # Encontrar estación donde está montado el caso
    workstation_id, mount_service = await _find_case_workstation(case_id)
    
    if not mount_service:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    
    files = mount_service.list_files(
        case_id, 
        request.path, 
        request.recursive, 
        request.max_depth
    )
    
    return {
        'case_id': case_id,
        'path': request.path,
        'files': files,
        'total_files': len(files) if files else 0
    }

@app.get("/api/v1/cases/{case_id}/files/content")
async def get_file_content(case_id: str, file_path: str):
    """Endpoint para obtener contenido de archivo"""
    
    # Encontrar servicio de archivos
    workstation_id, file_service = await _find_case_file_service(case_id)
    
    if not file_service:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    
    content = file_service.get_file_content(case_id, file_path)
    
    if content is None:
        raise HTTPException(status_code=404, detail="Archivo no encontrado")
    
    return StreamingResponse(
        io.BytesIO(content),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename={os.path.basename(file_path)}"}
    )

@app.get("/api/v1/cases/{case_id}/files/header")
async def get_file_header(case_id: str, file_path: str, bytes_count: int = 64):
    """Endpoint para obtener header de archivo (para filtros)"""
    
    workstation_id, file_service = await _find_case_file_service(case_id)
    
    if not file_service:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    
    header = file_service.get_file_header(case_id, file_path, bytes_count)
    
    if header is None:
        raise HTTPException(status_code=404, detail="Archivo no encontrado")
    
    return {
        'case_id': case_id,
        'file_path': file_path,
        'bytes_requested': bytes_count,
        'bytes_returned': len(header),
        'header_b64': base64.b64encode(header).decode('utf-8')
    }

@app.get("/api/v1/cases/{case_id}/files/metadata")
async def get_file_metadata(case_id: str, file_path: str):
    """Endpoint para obtener metadatos forenses de archivo"""
    
    workstation_id, file_service = await _find_case_file_service(case_id)
    
    if not file_service:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    
    metadata = file_service.get_file_metadata(case_id, file_path)
    
    if metadata is None:
        raise HTTPException(status_code=404, detail="Archivo no encontrado")
    
    return metadata

@app.delete("/api/v1/cases/{case_id}/unmount")
async def unmount_case(case_id: str):
    """Endpoint para desmontar caso"""
    
    workstation_id, mount_service = await _find_case_workstation(case_id)
    
    if not mount_service:
        raise HTTPException(status_code=404, detail="Caso no encontrado")
    
    success = mount_service.unmount_case(case_id)
    
    if success:
        return {'case_id': case_id, 'status': 'unmounted'}
    else:
        raise HTTPException(status_code=500, detail="Error desmontando caso")

@app.get("/api/v1/workstations/status")
async def get_workstations_status():
    """Obtiene estado de todas las estaciones de trabajo"""
    
    status = {}
    for workstation_id, mount_service in mount_services.items():
        status[workstation_id] = {
            'active_cases': len(mount_service.mounted_cases),
            'cases': list(mount_service.mounted_cases.keys()),
            'available': len(mount_service.mounted_cases) < 5  # Max 5 casos por estación
        }
    
    return status

# Funciones auxiliares
async def _select_available_workstation():
    """Selecciona estación de trabajo disponible"""
    for workstation_id, mount_service in mount_services.items():
        if len(mount_service.mounted_cases) < 5:  # Máximo 5 casos por estación
            return workstation_id
    return None

async def _find_case_workstation(case_id):
    """Encuentra la estación donde está montado un caso"""
    for workstation_id, mount_service in mount_services.items():
        if case_id in mount_service.mounted_cases:
            return workstation_id, mount_service
    return None, None

async def _find_case_file_service(case_id):
    """Encuentra el servicio de archivos para un caso"""
    workstation_id, mount_service = await _find_case_workstation(case_id)
    if workstation_id:
        return workstation_id, file_services.get(workstation_id)
    return None, None

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080)
```

### Fase 3: Servicios Especializados

#### 3.1 PGP Analysis Service

```python
class PGPAnalysisService:
    """Servicio especializado en análisis PGP"""
    
    def __init__(self, gateway_client, logger=None):
        self.gateway_client = gateway_client
        self.logger = logger
        
    async def scan_case_for_pgp(self, case_id, progress_callback=None):
        """
        Escanea caso completo buscando artefactos PGP
        
        Args:
            case_id: ID del caso
            progress_callback: Función para reportar progreso
            
        Returns:
            dict: Resultados del análisis PGP
        """
        results = {
            'case_id': case_id,
            'scan_started': datetime.now().isoformat(),
            'pgp_artifacts': [],
            'total_files_scanned': 0,
            'pgp_files_found': 0,
            'scan_stats': {
                'by_type': defaultdict(int),
                'by_significance': defaultdict(int)
            }
        }
        
        try:
            # Obtener lista de todos los archivos
            files_response = await self.gateway_client.list_files(
                case_id, 
                path="/", 
                recursive=True
            )
            
            total_files = len(files_response['files'])
            self.logger.info(f"Iniciando análisis PGP de {total_files} archivos")
            
            # Procesar archivos en lotes para eficiencia
            batch_size = 100
            for i in range(0, total_files, batch_size):
                batch = files_response['files'][i:i+batch_size]
                
                # Procesar lote
                batch_results = await self._process_file_batch(case_id, batch)
                results['pgp_artifacts'].extend(batch_results)
                
                # Actualizar estadísticas
                results['total_files_scanned'] += len(batch)
                results['pgp_files_found'] += len(batch_results)
                
                for artifact in batch_results:
                    results['scan_stats']['by_type'][artifact['pgp_type']] += 1
                    results['scan_stats']['by_significance'][artifact['forensic_significance']] += 1
                
                # Reportar progreso
                if progress_callback:
                    progress = (i + len(batch)) / total_files * 100
                    progress_callback(progress, results['pgp_files_found'])
            
            results['scan_completed'] = datetime.now().isoformat()
            self.logger.info(f"Análisis completado: {results['pgp_files_found']} artefactos PGP encontrados")
            
            return results
            
        except Exception as e:
            self.logger.error(f"Error en análisis PGP: {e}")
            results['error'] = str(e)
            return results
    
    async def _process_file_batch(self, case_id, file_batch):
        """Procesa un lote de archivos para detectar PGP"""
        pgp_artifacts = []
        
        for file_info in file_batch:
            # Saltar directorios y archivos muy grandes
            if file_info.get('is_directory') or file_info.get('size', 0) > 100 * 1024 * 1024:
                continue
            
            try:
                # Obtener header para filtro rápido
                header_response = await self.gateway_client.get_file_header(
                    case_id, 
                    file_info['path'],
                    64
                )
                
                header_bytes = base64.b64decode(header_response['header_b64'])
                
                # Filtro rápido PGP
                if self._is_pgp_candidate(header_bytes):
                    # Obtener contenido completo
                    content = await self.gateway_client.get_file_content(
                        case_id, 
                        file_info['path']
                    )
                    
                    # Análisis PGP completo
                    pgp_obj = PGPUtils.identify_and_create(content)
                    
                    if pgp_obj:
                        # Crear resultado forense
                        artifact = await self._create_pgp_artifact_result(
                            case_id, 
                            file_info, 
                            pgp_obj,
                            content
                        )
                        pgp_artifacts.append(artifact)
                        
            except Exception as e:
                self.logger.debug(f"Error procesando {file_info['path']}: {e}")
                continue
        
        return pgp_artifacts
    
    def _is_pgp_candidate(self, header_bytes):
        """Filtro rápido para candidatos PGP"""
        if len(header_bytes) < 1:
            return False
        
        # ASCII headers
        pgp_ascii_headers = [
            b"-----BEGIN PGP PUBLIC KEY",
            b"-----BEGIN PGP PRIVATE KEY", 
            b"-----BEGIN PGP MESSAGE",
            b"-----BEGIN PGP SIGNATURE",
            b"-----BEGIN PGP SIGNED MESSAGE"
        ]
        
        for header in pgp_ascii_headers:
            if header in header_bytes:
                return True
        
        # Binary: primer byte debe tener bit alto
        if (header_bytes[0] & 0x80) != 0:
            # Validación adicional de packet header
            return self._validate_pgp_binary_header(header_bytes)
        
        return False
    
    def _validate_pgp_binary_header(self, header_bytes):
        """Valida estructura de packet header binario"""
        if len(header_bytes) < 2:
            return False
            
        first_byte = header_bytes[0]
        
        # Old format: 10TTLLLL
        if (first_byte & 0x40) == 0:
            packet_tag = (first_byte & 0x3C) >> 2
            return 1 <= packet_tag <= 19
        
        # New format: 11TTTTTT  
        else:
            packet_tag = first_byte & 0x3F
            return 1 <= packet_tag <= 19
    
    async def _create_pgp_artifact_result(self, case_id, file_info, pgp_obj, content):
        """Crea resultado de artefacto PGP con análisis forense"""
        
        # Obtener metadatos forenses completos
        metadata_response = await self.gateway_client.get_file_metadata(
            case_id, 
            file_info['path']
        )
        
        # Evaluar significancia forense
        pgp_type = pgp_obj.get_type()
        if pgp_type == PGPType.SECRET_KEY:
            significance = 'critical'
            notes = [
                "CLAVE SECRETA - Control activo de identidad digital",
                "Capacidad de suplantación criptográfica", 
                "Acceso a comunicaciones privadas",
                "VALOR PROBATORIO: ALTO"
            ]
        elif pgp_type == PGPType.KEYRING:
            significance = 'high'
            notes = [
                "KEYRING - Colección de múltiples claves",
                "Mapa de red de contactos del sospechoso",
                "Puede contener claves secretas",
                "VALOR PROBATORIO: ALTO si contiene claves secretas"
            ]
        elif pgp_type == PGPType.MESSAGE:
            significance = 'high'
            notes = [
                "MENSAJE PGP - Comunicación cifrada/firmada",
                "Evidencia de actividad criptográfica", 
                "Requiere análisis de destinatarios/firmantes",
                "VALOR PROBATORIO: MEDIO-ALTO"
            ]
        elif pgp_type == PGPType.SIGNATURE:
            significance = 'medium'
            notes = [
                "FIRMA DIGITAL - Evidencia de autenticación",
                "Puede probar autoría de documentos",
                "VALOR PROBATORIO: MEDIO"
            ]
        else:
            significance = 'low'
            notes = ["Artefacto PGP de baja prioridad forense"]
        
        return {
            'case_id': case_id,
            'file_path': file_info['path'],
            'file_size': file_info.get('size', len(content)),
            'pgp_type': pgp_type.value,
            'pgp_format': pgp_obj.format.value if pgp_obj.format else None,
            'packets_count': len(pgp_obj.packets_found) if pgp_obj.packets_found else 0,
            'forensic_significance': significance,
            'forensic_notes': notes,
            'file_metadata': metadata_response,
            'analysis_timestamp': datetime.now().isoformat(),
            'pgp_details': pgp_obj.to_dict() if hasattr(pgp_obj, 'to_dict') else {}
        }
    
    async def analyze_pgp_file(self, case_id, file_path):
        """Análisis profundo de archivo PGP específico"""
        try:
            # Obtener contenido del archivo
            content = await self.gateway_client.get_file_content(case_id, file_path)
            
            # Crear objeto PGP
            pgp_obj = PGPUtils.identify_and_create(content)
            
            if not pgp_obj:
                return {'error': 'No es un archivo PGP válido'}
            
            # Análisis detallado según tipo
            analysis = {
                'case_id': case_id,
                'file_path': file_path,
                'pgp_type': pgp_obj.get_type().value,
                'detailed_analysis': await self._perform_detailed_analysis(pgp_obj),
                'forensic_recommendations': self._get_forensic_recommendations(pgp_obj)
            }
            
            return analysis
            
        except Exception as e:
            self.logger.error(f"Error en análisis detallado: {e}")
            return {'error': str(e)}
    
    async def _perform_detailed_analysis(self, pgp_obj):
        """Realiza análisis detallado según tipo de objeto PGP"""
        pgp_type = pgp_obj.get_type()
        
        if pgp_type == PGPType.SECRET_KEY:
            return await self._analyze_secret_key(pgp_obj)
        elif pgp_type == PGPType.PUBLIC_KEY:
            return await self._analyze_public_key(pgp_obj)
        elif pgp_type == PGPType.KEYRING:
            return await self._analyze_keyring(pgp_obj)
        elif pgp_type == PGPType.MESSAGE:
            return await self._analyze_message(pgp_obj)
        elif pgp_type == PGPType.SIGNATURE:
            return await self._analyze_signature(pgp_obj)
        else:
            return {'type': 'unknown', 'details': 'Tipo PGP no reconocido'}
    
    async def _analyze_secret_key(self, secret_key_obj):
        """Análisis específico de clave secreta"""
        return {
            'type': 'secret_key_analysis',
            'key_algorithm': getattr(secret_key_obj, 'algorithm', 'unknown'),
            'key_size': getattr(secret_key_obj, 'key_size', 'unknown'),
            'creation_date': getattr(secret_key_obj, 'creation_date', 'unknown'),
            'expiration_date': getattr(secret_key_obj, 'expiration_date', 'unknown'),
            'user_ids': getattr(secret_key_obj, 'user_ids', []),
            'is_protected': getattr(secret_key_obj, 'is_protected', False),
            'fingerprint': getattr(secret_key_obj, 'fingerprint', 'unknown'),
            'forensic_priority': 'CRITICAL - Permite suplantación de identidad'
        }
    
    def _get_forensic_recommendations(self, pgp_obj):
        """Genera recomendaciones forenses específicas"""
        pgp_type = pgp_obj.get_type()
        
        recommendations = []
        
        if pgp_type == PGPType.SECRET_KEY:
            recommendations.extend([
                "Verificar si la clave está protegida con contraseña",
                "Analizar User IDs para identificar al propietario",
                "Buscar mensajes cifrados con esta clave en el sistema",
                "Comprobar si se ha usado para firmar documentos",
                "Investigar cómo el sospechoso obtuvo esta clave"
            ])
        elif pgp_type == PGPType.MESSAGE:
            recommendations.extend([
                "Intentar descifrar si se posee la clave secreta correspondiente",
                "Analizar metadatos de destinatarios y firmantes",
                "Determinar el contexto temporal del mensaje",
                "Buscar claves relacionadas en el sistema"
            ])
        elif pgp_type == PGPType.KEYRING:
            recommendations.extend([
                "Extraer y analizar cada clave individualmente",
                "Mapear red de contactos del sospechoso",
                "Identificar claves secretas vs públicas",
                "Analizar patrones de uso y fechas"
            ])
        
        return recommendations
    
    async def generate_pgp_report(self, case_id):
        """Genera reporte forense PGP completo"""
        try:
            # Realizar análisis completo
            scan_results = await self.scan_case_for_pgp(case_id)
            
            # Generar reporte estructurado
            report = {
                'case_id': case_id,
                'report_generated': datetime.now().isoformat(),
                'executive_summary': self._generate_executive_summary(scan_results),
                'detailed_findings': scan_results['pgp_artifacts'],
                'forensic_timeline': self._generate_forensic_timeline(scan_results),
                'recommendations': self._generate_case_recommendations(scan_results),
                'technical_appendix': {
                    'scan_statistics': scan_results['scan_stats'],
                    'methodology': 'RFC 4880 compliant PGP analysis',
                    'tools_used': ['PGPUtils', 'ForensicAnalysisFramework']
                }
            }
            
            return report
            
        except Exception as e:
            self.logger.error(f"Error generando reporte: {e}")
            return {'error': str(e)}
    
    def _generate_executive_summary(self, scan_results):
        """Genera resumen ejecutivo del análisis"""
        total_artifacts = len(scan_results['pgp_artifacts'])
        critical_artifacts = len([a for a in scan_results['pgp_artifacts'] 
                                if a['forensic_significance'] == 'critical'])
        
        summary = f"""
        RESUMEN EJECUTIVO - ANÁLISIS PGP FORENSE
        
        Se analizaron {scan_results['total_files_scanned']} archivos en el caso {scan_results['case_id']}.
        Se identificaron {total_artifacts} artefactos PGP relevantes.
        
        HALLAZGOS CRÍTICOS: {critical_artifacts} artefactos de máxima prioridad forense.
        
        IMPLICACIONES:
        - Presencia de material criptográfico PGP en el sistema del sospechoso
        - Posible capacidad de cifrado/descifrado de comunicaciones
        - Evidencia de uso de herramientas de privacidad digital
        """
        
        return summary.strip()
```

## Stack Tecnológico

### Backend Services
- **API Gateway**: FastAPI/Flask (Python)
- **Message Queue**: Redis/RabbitMQ para jobs asíncronos
- **Database**: 
  - PostgreSQL para metadatos y casos
  - MongoDB para reportes y análisis
- **Cache**: Redis para contenido frecuente
- **Monitoring**: Prometheus + Grafana para métricas

### Forensic Workstations
- **Sistema Operativo**: Ubuntu 22.04 LTS + SIFT Toolkit
- **Herramientas de Montaje**: 
  - ewf-tools (imágenes E01)
  - afflib-tools (imágenes AFF)
  - sleuthkit (análisis de sistemas de archivos)
- **Sistemas de Archivos**: Soporte nativo del kernel Linux
- **Storage**: NFS/CIFS compartido para imágenes forenses

### Deployment y Orchestración
- **Containerización**: Docker + Docker Compose
- **Orchestración**: Kubernetes para producción
- **CI/CD**: GitLab CI/Jenkins
- **Infrastructure as Code**: Terraform/Ansible
- **Secrets Management**: HashiCorp Vault

## Plan de Implementación

### Sprint 1-2: Fundación (2-3 semanas)

**Objetivo**: Crear MVP funcional

**Estructura de proyecto**:
```
forensic-distributed/
├── services/
│   ├── mount-service/          # Servicio de montaje
│   │   ├── src/
│   │   ├── tests/
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   ├── file-service/           # Servicio de archivos  
│   │   ├── src/
│   │   ├── tests/
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   └── gateway/                # API Gateway
│       ├── src/
│       ├── tests/
│       ├── Dockerfile
│       └── requirements.txt
├── workstations/
│   ├── forensic-ubuntu/
│   │   ├── Dockerfile          # Imagen base forensic workstation
│   │   └── setup-scripts/      # Scripts de instalación
│   └── docker-compose.yml      # Setup workstations
├── clients/
│   └── python-client/          # Cliente Python
│       ├── forensic_client/
│       ├── examples/
│       └── tests/
├── shared/
│   ├── models/                 # Modelos de datos compartidos
│   └── utils/                  # Utilidades comunes
├── docs/
│   ├── api-specification.yaml  # OpenAPI spec
│   ├── deployment-guide.md
│   └── user-manual.md
├── docker-compose.yml          # Setup desarrollo completo
├── docker-compose.prod.yml     # Setup producción
└── README.md
```

**Entregables Sprint 1-2**:
- [ ] Servicios básicos funcionando en Docker
- [ ] API Gateway con endpoints fundamentales
- [ ] Cliente Python funcional
- [ ] Documentación de API
- [ ] Tests unitarios básicos

### Sprint 3-4: Integración (2-3 semanas)

**Objetivo**: Comunicación robusta entre servicios

**Tareas principales**:
- [ ] Implementar service discovery
- [ ] Agregar manejo de errores robusto
- [ ] Sistema de logs centralizado
- [ ] Métricas y monitoring básico
- [ ] Load balancing entre workstations
- [ ] Tests de integración

**Entregables Sprint 3-4**:
- [ ] Sistema funcionando end-to-end
- [ ] Manejo de múltiples casos simultáneos
- [ ] Dashboard de monitoring
- [ ] Documentación de deployment

### Sprint 5-6: Especialización PGP (2-3 semanas)

**Objetivo**: Integración completa con análisis PGP

**Tareas principales**:
- [ ] Integrar PGPUtils existente
- [ ] Implementar PGPAnalysisService
- [ ] Optimizaciones de rendimiento
- [ ] Generación de reportes forenses
- [ ] Interface web para visualización

**Entregables Sprint 5-6**:
- [ ] Análisis PGP completamente funcional
- [ ] Reportes forenses profesionales
- [ ] Interface de usuario
- [ ] Optimizaciones de performance
- [ ] Documentación completa de usuario

### Sprint 7-8: Production Ready (2-3 semanas)

**Objetivo**: Preparar para producción

**Tareas principales**:
- [ ] Seguridad y autenticación
- [ ] Backup y recovery
- [ ] Escalabilidad horizontal
- [ ] Certificaciones de seguridad
- [ ] Training y documentación

## Consideraciones de Seguridad

### Acceso a Evidencias
- **Principio de menor privilegio**: Solo acceso necesario
- **Audit logging**: Registro completo de accesos
- **Chain of custody**: Trazabilidad completa
- **Encryption at rest**: Evidencias cifradas en reposo

### Comunicaciones
- **TLS/SSL**: Todas las comunicaciones cifradas
- **API Authentication**: OAuth2/JWT tokens
- **Network segmentation**: VLANs dedicadas
- **VPN access**: Acceso remoto seguro

### Compliance
- **ISO 27037**: Directrices para evidencia digital
- **NIST guidelines**: Mejores prácticas forenses
- **Chain of custody**: Documentación legal
- **Data retention**: Políticas de retención

## Métricas y Monitoring

### Métricas Técnicas
- **Response time**: Tiempo de respuesta de APIs
- **Throughput**: Archivos procesados por segundo
- **Error rate**: Tasa de errores por servicio
- **Resource usage**: CPU, memoria, disco por workstation

### Métricas Forenses
- **Cases processed**: Casos procesados por día
- **Evidence integrity**: Verificación de hashes
- **Analysis coverage**: Porcentaje de archivos analizados
- **Artifact detection rate**: Tasa de detección PGP

### Alertas
- **Service downtime**: Caída de servicios críticos
- **Evidence corruption**: Problemas de integridad
- **Capacity warnings**: Límites de capacidad
- **Security incidents**: Accesos no autorizados

## Escalabilidad

### Horizontal Scaling
- **Multiple workstations**: Agregar más estaciones Linux
- **Load balancing**: Distribución automática de carga
- **Auto-scaling**: Escalado automático según demanda
- **Multi-region**: Despliegue en múltiples ubicaciones

### Performance Optimization
- **Caching strategy**: Cache inteligente de archivos frecuentes
- **Parallel processing**: Procesamiento paralelo de casos
- **Database optimization**: Índices y particionado
- **Content delivery**: CDN para archivos estáticos

## Conclusión

Esta arquitectura distribuida proporciona:

1. **Máxima compatibilidad** con todos los formatos forenses
2. **Escalabilidad horizontal** para múltiples casos
3. **Separación de responsabilidades** clara
4. **Robustez** mediante herramientas probadas
5. **Flexibilidad** para agregar nuevos tipos de análisis

La implementación por fases permite un desarrollo incremental y controlado, con entregas funcionales en cada sprint.

El enfoque de microservicios facilita el mantenimiento y permite que diferentes equipos trabajen en paralelo en distintos componentes.

La integración con herramientas forenses estándar garantiza la aceptación en entornos profesionales y judiciales.