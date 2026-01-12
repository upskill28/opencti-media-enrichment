# OpenCTI Media Report Enrichment

Standalone Python script for enriching media reports in OpenCTI with AI-extracted entities.

## Features

- Scans media reports in OpenCTI that haven't been processed
- Fetches article content from external URLs
- Uses OpenAI to check relevance (threat intel vs generic content)
- Extracts entities: threat actors, malware, countries, sectors, vulnerabilities
- Matches extracted entities to existing OpenCTI entities
- Auto-links high-confidence matches (≥90%)
- Generates AI summaries for reports
- Tracks processed reports using the `intel-bridge-enriched` label

## Installation

```bash
pip install -r requirements.txt
```

## Configuration

Edit the script to set your API keys (lines 23-25):

```python
OPENCTI_URL = "http://localhost:8080/graphql"
OPENCTI_TOKEN = "your-opencti-token"
OPENAI_API_KEY = "your-openai-key"
```

## Usage

```bash
# Test connections
python opencti-media-enrichment.py --test

# Process up to 25 reports (default)
python opencti-media-enrichment.py

# Process specific number of reports
python opencti-media-enrichment.py --limit 50

# Run without auto-applying (dry run style)
python opencti-media-enrichment.py --no-auto
```

## How It Works

1. Queries OpenCTI for media reports without the `intel-bridge-enriched` label
2. For each report:
   - Fetches article content from the external URL
   - Checks if it's actual threat intel (skips generic content)
   - Generates a factual 2-3 sentence summary
   - Extracts entities (threat actors, malware, countries, sectors, CVEs)
   - Matches entities to existing OpenCTI entities
   - Links entities with ≥90% confidence
   - Updates the report description with the summary
3. Adds the `intel-bridge-enriched` label to prevent reprocessing

## Scheduling

Run periodically via cron on the OpenCTI server:

```bash
# Every 30 minutes
*/30 * * * * /usr/bin/python3 /path/to/opencti-media-enrichment.py --limit 25 >> /var/log/media-enrichment.log 2>&1
```
