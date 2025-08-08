from hansken_extraction_plugin.api.extraction_plugin import ExtractionPlugin
from hansken_extraction_plugin.api.plugin_info import Author, MaturityLevel, PluginId, PluginInfo, PluginResources
from hansken_extraction_plugin.decorators.transformer import transformer
from hansken_extraction_plugin.runtime.extraction_plugin_runner import run_with_hanskenpy
from logbook import Logger

log = Logger(__name__)


class Plugin(ExtractionPlugin):

    """
    maturity : Indica el estado de desarrollo y confiabilidad del plugin:
    - niveles disponibles:
        - MaturityLevel.PROOF_OF_CONCEPT: Plugin experimental, solo para pruebas
        - MaturityLevel.EXPERIMENTAL: Funciona pero puede tener bugs o cambios
        - MaturityLevel.STABLE: Plugin maduro, listo para producción
    - Impacto:
        - Hansken puede mostrar advertencias con plugins no-STABLE
        - Influye en decisiones de despliegue en entornos críticos
        - Los usuarios saben qué esperar del plugin
        
    matcher : Es una query HQL (Hansken Query Language) que define exactamente qué traces procesará tu plugin

        Ejemplos comunes:

        # Solo archivos sin procesar
        matcher='$data.type=raw'

        # Solo archivos PDF
        matcher='file.extension=pdf'

        # Solo imágenes
        matcher='$data.mimeType=image/*'

        # Archivos específicos por nombre
        matcher='file.name=*.log'

        # Múltiples condiciones
        matcher='file.extension=doc AND file.size>1000'

        ¿Por qué es crítico?

        - Performance: Hansken solo envía traces que coincidan
        - Especialización: Tu plugin solo ve datos relevantes
        - Escalabilidad: Evita procesar millones de traces innecesarios
        
    resources : Define cuántos recursos del sistema puede usar tu plugin
    
    Parámetros:

    PluginResources(
        maximum_cpu=2,        # Núcleos de CPU
        maximum_memory=512,   # RAM en MB
        maximum_workers=6     # Procesos paralelos
    )

    Consideraciones:

    - CPU: Más núcleos = procesamiento más rápido
    - Memory: Según tamaño de archivos que proceses
    - Workers: Paralelismo (6 traces simultáneos)

    Impacto en rendimiento:

    - Pocos recursos = procesamiento lento
    - Muchos recursos = puede saturar el sistema
    
    """



    def plugin_info(self):
        plugin_info = PluginInfo(
            id=PluginId(domain='domain', category='category', name='gpg_advanced_plugin'),
            version='0.0.0',
            description='A GPG advanced plugin for Hansken',
            author=Author('Roberto Blasco', 'robertob@guardiacivil.es', 'Guardia Civil'),
            maturity=MaturityLevel.PROOF_OF_CONCEPT,
            webpage_url='',  # e.g. url to the code repository of your plugin
            matcher='$data.type=raw',  # add the query for the types of traces your plugin should match
            license='Apache License 2.0',
            resources=PluginResources(maximum_cpu=2, maximum_memory=512, maximum_workers=6),
        )
        return plugin_info

    def process(self, trace, data_context):
        
        # Debug: mostrar todas las claves del trace
        log.info("=== CLAVES DISPONIBLES EN TRACE ===")
        log.info(f"Total de claves: {len(trace.keys())}")
        print(f"Total de claves: {len(trace.keys())}")

        for key in sorted(trace.keys()):
            value = trace.get(key)
            log.info(f"{key}: {value}")
            print(f"{key}: {value}")

        log.info("=== FIN CLAVES ===")
        
        
        log.info(f"processing trace {trace.get('name')}")
        file_size = data_context.size()
        trace['file.size'] = file_size

        file_path = trace.get('name')
        try :
            with open(file_path, 'rb') as file:
                file_bytes = file.read()
            trace['file_content'] = file_bytes
            log.info(f"File {file_path} read successfully, size: {len(file_bytes)} bytes")
        except Exception as e:
            log.error(f"Error reading file {file_path}: {e}")
            trace['file_content'] = None


    @transformer
    def example_transformer(self, name: str) -> str:
        # Optional transformer method that can be executed on-demand via the Hansken REST API.
        # Multiple argument types and return types are supported.
        # For more information see:
        #  https://netherlandsforensicinstitute.github.io/hansken-extraction-plugin-sdk-documentation/latest/dev/python/transformers.html
        return f"Hello {name}"

if __name__ == '__main__':
    # Optional main method to run your plugin with Hansken.py
    # See detail at:
    #  https://netherlandsforensicinstitute.github.io/hansken-extraction-plugin-sdk-documentation/latest/dev/python/hanskenpy.html
    run_with_hanskenpy(Plugin)

