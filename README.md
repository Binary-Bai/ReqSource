# ReqSource Module

## 1. Overview

**ReqSource** is a *request-aware taint source refinement module* in the HermeScan project. It runs after coarse source discovery and before taint propagation. By recovering request semantics (URIs and parameter keys) from the firmware's frontend artifacts and correlating them with backend handler functions and key extraction points in the binary, it filters out irrelevant source call sites, significantly improving the precision and efficiency of IoT firmware binary taint analysis.

The module is designed based on the intermediate representation proposed in the **ReqSource** paper. It provides rich evidence tracking, semantic contexts, and refined source sites with confidence scores.

**Core Goals**:
- Reduce false positives by retaining only sources related to real web request parameters.
- Produce interpretable analysis artifacts in clean JSON format with full evidence chains.
- Support multiple analysis modes (`baseline` / `keyonly` / `pattern` / `full`).
- Optional LLM integration for ambiguous role classification (currently uses a deterministic heuristic mock).

## 2. Key Features

- **Frontend Semantics Recovery**: Static extraction of URI pools, key pools, and URI-Key mappings from HTML, JS, XML, and template files using regex.
- **Backend URI Handler Identification**: Locates string references, registration functions, constant tables, CGI patterns, etc. using angr CFG and heuristics.
- **Key Handling Event Detection**: Identifies parameter extraction code within the reachable scope of URI handlers.
- **Request Context Building**: Aggregates URIs, keys, handlers, extraction events, and supporting evidence.
- **Semantic Completion & Filtering**: Conservative rules for hidden URIs/keys, dangling keyword removal, and scope-based filtering.
- **Refined Source Sites**: Projects semantic contexts back to coarse source call sites with confidence scores for taint analysis.
- **Comprehensive Artifacts**: Exports multiple structured JSON files for debugging and visualization.
- **LLM Support**: Optional classification into roles like `URI_REGISTRATION`, `KEY_HANDLING`, `URI_DISPATCH`, etc.

## 3. Architecture

### Main Components

- **`models.py`**: Dataclasses representing the IR from the ReqSource paper (`Evidence`, `FrontendRequestSemantics`, `URIHandlingPath`, `KeyHandlingEvent`, `RequestContext`, `RefinedSourceSite`, `ReqSourceRunResult`).
- **`refiner.py`**: Core `ReqSourceRefiner` class implementing the full pipeline in the `run()` method.
- **`frontend_recovery.py`**: Regex-based frontend parser (no JavaScript execution).
- **`binary_utils.py`**: Angr utilities for string address finding, conservative cross-references, and callgraph reachability analysis.
- **`integration.py`**: Hook function `apply_reqsource_if_enabled()` used by the main scanner.
- **`llm_resolver.py`**: Provider pattern with mock heuristic implementation.
- **`reqsource_config.py`**: Configuration class supporting four operating modes.

See `README_EN.md` for the previous detailed English version if needed, or refer to extensive docstrings in the source files.

### Data Flow

```
Firmware (frontend files) → Regex Extraction → Frontend Semantics
          ↓
Binary + Angr CFG → Heuristic Analysis → URI Paths + Key Events
          ↓
Request Contexts → Semantic Filtering → Refined Source Sites
          ↓
Filtered coarse sources → Precise Taint Analysis (HermeScan)
```

## 4. Usage

### CLI Flags (HermeScanProject.py)

```bash
python HSEngine/src/HermeScanProject.py \
  -b /path/to/binary \
  -d /path/to/firmware_extracted \
  -o /path/to/output \
  --enable-reqsource \
  --reqsource-mode full \
  --reqsource-debug \
  [--enable-reqsource-llm]
```

**Parameters**:
- `--enable-reqsource`: Enable refinement (default: disabled)
- `--reqsource-mode`: `baseline` | `keyonly` | `pattern` | `full` (default: `full`)
- `--reqsource-debug`: Verbose logging
- `--enable-reqsource-llm`: Enable LLM classification (mocked by default)

### Integration

In `HermeScanProject.py`, after calling `get_sources_node()`, the system calls:

```python
sources_info, rs_result = apply_reqsource_if_enabled(
    rs_cfg, firmware_root, bin_path, vuls_scanner, sources_info, logger
)
```

If ReqSource filters everything, it safely falls back to the original coarse sources.

## 5. Output Files

When enabled, the following files are generated in the output directory:

- `recovered_uris.json`
- `recovered_keys.json`
- `recovered_uri_key_map.json`
- `uri_key_handler_map.json`
- `request_contexts.json` (main semantic output)
- `refined_sources.json` (refined sources with confidence & evidence)
- `filtering_log.json`, `completion_log.json`

All data models implement `.to_dict()` for easy JSON serialization.

## 6. Heuristics

Key patterns used:
- Registration hints: `register`, `route`, `asp`, `webs`, `http`, `cgi`, `handler`
- Parameter extraction: `getvar`, `getparam`, `query`, `cgi`, `param`, `value`, `parse`, `getenv`...
- Noise filtering: logging, printf, render, debug functions
- CGI detection: `execv*`, `system`, `popen`, `spawn`

## 7. Relationship to HermeScan

ReqSource sits between:
- **Upstream**: SaTC clustering + IDA Python CFG reconstruction + coarse source discovery
- **This Module**: Request-aware semantic recovery and source filtering
- **Downstream**: More accurate reaching-definition taint analysis

It is particularly effective for web-related vulnerabilities (Buffer Overflow, Command Injection, etc.) in IoT firmware.

---

**Project**: HermeScan (HSEngine + SaTC)  

