# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a Hansken Extraction Plugin template for Python, based on version 0.9.5. Hansken is a digital forensics platform, and this template provides a foundation for creating custom extraction plugins that process forensic data traces.

## Architecture

The plugin follows a simple single-file architecture:

- **plugin.py**: Main plugin implementation containing:
  - `Plugin` class extending `ExtractionPlugin`
  - `plugin_info()` method defining plugin metadata and resource requirements
  - `process()` method for trace processing logic
  - Optional `@transformer` decorated methods for on-demand API transformations
  - Main entry point for Hansken.py integration

- **testdata/**: Contains input test data (*.raw, *.trace files) and expected results
- **Dockerfile**: Multi-stage build for creating distributable plugin images
- **requirements.in**: Plugin dependencies (use pip-tools workflow)

## Development Commands

### Testing and Development
- `tox`: Run plugin tests
- `tox -e regenerate`: Regenerate expected test results after plugin changes
- `tox -e integration-test`: Run tests against packaged plugin (requires Docker)

### Dependency Management  
- `tox -e upgrade`: Regenerate requirements.txt from requirements.in using pip-tools

### Packaging and Distribution
- `tox -e package`: Create extraction plugin OCI/Docker image for Hansken deployment

### Running Plugin Standalone
- `python plugin.py`: Run plugin with Hansken.py for local development

## Plugin Implementation Workflow

1. Update plugin metadata in `plugin_info()` method (plugin.py:13-24)
2. Implement trace processing logic in `process()` method (plugin.py:26-28)
3. Add test data to `testdata/input/`
4. Regenerate expected results with `tox -e regenerate`
5. Verify tests pass with `tox`
6. Add dependencies to `requirements.in` and run `tox -e upgrade`

## Key Implementation Points

- Plugin matcher query defines which traces the plugin processes (plugin.py:20)
- Plugin resources (CPU, memory, workers) are configurable (plugin.py:22)
- Transformers are optional on-demand API methods decorated with `@transformer`
- Test framework uses trace/raw file pairs in testdata/input/
- Minimum Hansken version requirement: 47.22.0

## SDK Integration

Uses hansken-extraction-plugin SDK 0.9.5 with:
- ExtractionPlugin base class for plugin implementation
- PluginInfo for metadata and resource specification
- Built-in test framework via `test_plugin` command
- Docker packaging via `build_plugin` command