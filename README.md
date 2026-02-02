# WPPluginAudit

WPPluginAudit is a Python-based command-line tool that audits a list of WordPress plugins against the WPScan Vulnerability Database. Unlike scanners that crawl a live website, this tool takes a CSV file of plugins and their versions, making it ideal for auditing local projects, CI/CD pipelines, or inventory lists without needing live site access.

## Features

- **Batch Auditing**: Check plugins from a CSV file.
- **API Integration**: Uses the official WPScan API to get the latest vulnerability data.
- **Mock Mode**: Development mode to test logic without consuming API credits.
- **CSV Output**: Generates reports in CSV format.

## Installation

### Using pipx (Recommended)

To install and run the tool in an isolated environment:

```bash
pipx install .
```

Then you can run it from anywhere:

```bash
wp-plugin-audit --help
```

### Manual Installation

1. Clone this repository.
2. Install with pip:

```bash
pip install .
```

## Usage

To use WPPluginAudit, you need a WPScan API token. You can register for a free token at [wpscan.com](https://wpscan.com). Consider splitting your batches if you're using the free API to avoid hitting the limit mid run.

### Basic Command

```bash
wp-plugin-audit --api-token "YOUR_API_TOKEN" --input plugins.csv
```

### Arguments

| Argument | Description |
| :--- | :--- |
| `--api-token` | **Required**. Your WPScan API token. |
| `--input` | Path to the input CSV file which lists plugins to check. Default: `plugins.csv`. |
| `--output` | Path to save the detailed results CSV file. Optional. |
| `--mock` | Run in mock mode. Does not make real API calls. Useful for testing. |

### Input CSV Format

The input CSV file must have at least the following columns:

- `Slug`: The plugin slug (e.g., `elementor`, `woocommerce`).
- `Version`: The installed version of the plugin (e.g., `3.5.0`).
- `Plugin Name` (Optional): Friendly name for the plugin.

**Example `plugins.csv`:**
```csv
Plugin Name,Slug,Version
Elementor,elementor,3.5.0
Yoast SEO,wordpress-seo,17.0
```

## Output

The tool prints a summary to the console:
- **Status OK**: Plugin is safe.
- **Status VULNERABLE**: Plugin has known vulnerabilities for the installed version.

If `--output` is specified, a CSV file is generated containing details of any vulnerabilities found.

## Testing

To run the automated test suite:

```bash
python3 -m unittest test_wp_plugin_audit.py
```
