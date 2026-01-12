#!/usr/bin/env python3
"""
OpenCTI Media Report Entity Enrichment Script

Scans media reports in OpenCTI, extracts entities using AI,
matches them to existing OpenCTI entities, and creates relationships.
Uses the "intel-bridge-enriched" label to track processed reports.
"""

import json
import re
import time
import argparse
from datetime import datetime, timedelta
from typing import Optional, List, Dict
import requests
from bs4 import BeautifulSoup

# ============================================================================
# CONFIGURATION - HARDCODED API KEYS
# ============================================================================

OPENCTI_URL = "http://localhost:8080/graphql"
OPENCTI_TOKEN = "YOUR_OPENCTI_TOKEN_HERE"
OPENAI_API_KEY = "YOUR_OPENAI_API_KEY_HERE"

# Settings
ALLOWED_REPORT_TYPE = "media-report"
LABEL_ENRICHED = "intel-bridge-enriched"
AUTO_CONFIDENCE_THRESHOLD = 0.90
BATCH_SIZE = 25

# ============================================================================
# AI PROMPTS
# ============================================================================

RELEVANCE_CHECK_PROMPT = """Determine if this article is ACTUAL THREAT INTELLIGENCE or GENERIC CYBER CONTENT.

THREAT INTEL: Specific attacks, malware, threat actors, CVEs, breaches, ransomware, APTs, exploits.
GENERIC: How-to guides, product news, career advice, best practices, compliance, opinion pieces.

Respond with ONLY: "THREAT" or "GENERIC"
"""

SUMMARY_PROMPT = """Summarize this cybersecurity article in 2-3 factual sentences.
ONLY state facts - no assessments, judgments, or recommendations.
Simply state WHAT happened, WHO was involved, and WHEN.
"""

ENTITY_EXTRACTION_PROMPT = """Extract entity names from this cybersecurity article. Be EXTREMELY strict.

ONLY extract entities that are the MAIN SUBJECT of this article.
Do NOT extract entities mentioned in passing, as comparisons, or in "related articles" sections.

Return JSON only:
{
  "threat_actors": [],
  "malware": [],
  "countries": [],
  "sectors": [],
  "vulnerabilities": []
}
"""

# Common name mappings for better matching
COUNTRY_ALIASES = {
    "north korea": "Democratic People's Republic of Korea",
    "south korea": "Republic of Korea",
    "russia": "Russian Federation",
    "iran": "Iran (Islamic Republic of)",
    "venezuela": "Venezuela, Bolivarian Republic of",
    "uk": "United Kingdom",
    "usa": "United States",
    "uae": "United Arab Emirates",
}

# ============================================================================
# OPENCTI GRAPHQL
# ============================================================================

def graphql_query(query: str, variables: Dict = None) -> Dict:
    """Execute a GraphQL query against OpenCTI."""
    response = requests.post(
        OPENCTI_URL,
        json={"query": query, "variables": variables or {}},
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {OPENCTI_TOKEN}"
        }
    )
    if not response.ok:
        raise Exception(f"OpenCTI error: {response.status_code}")
    return response.json()


def find_or_create_label(label_name: str) -> Optional[str]:
    """Find or create a label in OpenCTI."""
    # Find
    result = graphql_query("""
        query($filters: FilterGroup) {
            labels(filters: $filters, first: 1) {
                edges { node { id } }
            }
        }
    """, {
        "filters": {
            "mode": "and",
            "filters": [{"key": "value", "values": [label_name], "operator": "eq"}],
            "filterGroups": []
        }
    })

    edges = result.get("data", {}).get("labels", {}).get("edges", [])
    if edges:
        return edges[0]["node"]["id"]

    # Create
    result = graphql_query("""
        mutation($input: LabelAddInput!) {
            labelAdd(input: $input) { id }
        }
    """, {"input": {"value": label_name, "color": "#4ade80"}})

    return result.get("data", {}).get("labelAdd", {}).get("id")


def add_label_to_report(report_id: str, label_id: str):
    """Add a label to a report."""
    graphql_query("""
        mutation($id: ID!, $input: StixRefRelationshipAddInput!) {
            reportEdit(id: $id) {
                relationAdd(input: $input) { id }
            }
        }
    """, {
        "id": report_id,
        "input": {"toId": label_id, "relationship_type": "object-label"}
    })


def search_entity(search_term: str, entity_type: str) -> Optional[Dict]:
    """Search for an entity in OpenCTI."""
    # Normalize country names
    if entity_type == "Country":
        normalized = COUNTRY_ALIASES.get(search_term.lower())
        if normalized:
            search_term = normalized

    result = graphql_query("""
        query($search: String!, $types: [String!]) {
            stixCoreObjects(search: $search, types: $types, first: 5) {
                edges {
                    node {
                        id
                        ... on IntrusionSet { name, aliases }
                        ... on Malware { name, aliases }
                        ... on Country { name }
                        ... on Sector { name }
                        ... on Vulnerability { name }
                    }
                }
            }
        }
    """, {"search": search_term, "types": [entity_type]})

    edges = result.get("data", {}).get("stixCoreObjects", {}).get("edges", [])
    if not edges:
        return None

    search_lower = search_term.lower()
    for edge in edges:
        entity = edge["node"]
        name = entity.get("name", "")
        aliases = [a.lower() for a in (entity.get("aliases") or [])]

        if name.lower() == search_lower:
            return {"id": entity["id"], "name": name, "confidence": 1.0}
        if search_lower in aliases:
            return {"id": entity["id"], "name": name, "confidence": 0.95}
        if search_lower in name.lower() or name.lower() in search_lower:
            return {"id": entity["id"], "name": name, "confidence": 0.85}

    # Don't return low-confidence matches that could be wrong
    return None


def add_entity_to_report(report_id: str, entity_id: str) -> bool:
    """Add an entity to a report."""
    result = graphql_query("""
        mutation($id: ID!, $input: StixRefRelationshipAddInput!) {
            reportEdit(id: $id) {
                relationAdd(input: $input) { id }
            }
        }
    """, {
        "id": report_id,
        "input": {"toId": entity_id, "relationship_type": "object"}
    })
    return not result.get("errors")


def update_report_description(report_id: str, description: str):
    """Update report description."""
    graphql_query("""
        mutation($id: ID!, $input: [EditInput!]!) {
            reportEdit(id: $id) {
                fieldPatch(input: $input) { id }
            }
        }
    """, {
        "id": report_id,
        "input": [{"key": "description", "value": [description]}]
    })


def delete_report(report_id: str) -> bool:
    """Delete a report from OpenCTI."""
    result = graphql_query("""
        mutation($id: ID!) {
            reportEdit(id: $id) {
                delete
            }
        }
    """, {"id": report_id})
    return not result.get("errors")


def get_unprocessed_media_reports(limit: int = BATCH_SIZE) -> List[Dict]:
    """Get media reports that don't have the enriched label."""
    thirty_days_ago = (datetime.now() - timedelta(days=30)).isoformat()

    result = graphql_query("""
        query($count: Int!, $filters: FilterGroup) {
            reports(first: $count, filters: $filters, orderBy: published, orderMode: desc) {
                edges {
                    node {
                        id
                        name
                        description
                        published
                        report_types
                        objectLabel { value }
                        externalReferences {
                            edges { node { url, source_name } }
                        }
                    }
                }
            }
        }
    """, {
        "count": limit * 2,  # Fetch extra since we filter
        "filters": {
            "mode": "and",
            "filters": [
                {"key": "entity_type", "values": ["Report"], "operator": "eq"},
                {"key": "report_types", "values": [ALLOWED_REPORT_TYPE], "operator": "eq"}
            ],
            "filterGroups": [{
                "mode": "and",
                "filters": [{"key": "published", "operator": "gte", "values": [thirty_days_ago]}],
                "filterGroups": []
            }]
        }
    })

    reports = []
    for edge in result.get("data", {}).get("reports", {}).get("edges", []):
        report = edge["node"]

        # Skip if already has enriched label
        labels = [l["value"] for l in (report.get("objectLabel") or [])]
        if LABEL_ENRICHED in labels:
            continue

        # Skip if no URL
        ext_refs = report.get("externalReferences", {}).get("edges", [])
        if not ext_refs or not ext_refs[0]["node"].get("url"):
            continue

        report["external_url"] = ext_refs[0]["node"]["url"]
        reports.append(report)

        if len(reports) >= limit:
            break

    return reports


# ============================================================================
# ARTICLE FETCHING
# ============================================================================

def fetch_article_content(url: str) -> Optional[str]:
    """Fetch and extract text from URL."""
    try:
        response = requests.get(url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }, timeout=15)

        if not response.ok:
            return None

        soup = BeautifulSoup(response.text, 'html.parser')
        for tag in soup(['script', 'style', 'nav', 'header', 'footer', 'aside']):
            tag.decompose()

        text = re.sub(r'\s+', ' ', soup.get_text(separator=' ', strip=True))
        return text[:6000] if len(text) > 100 else None
    except:
        return None


# ============================================================================
# OPENAI
# ============================================================================

def call_openai(prompt: str, content: str) -> str:
    """Call OpenAI API."""
    response = requests.post(
        "https://api.openai.com/v1/chat/completions",
        headers={"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"},
        json={
            "model": "gpt-4o-mini",
            "messages": [
                {"role": "system", "content": prompt},
                {"role": "user", "content": content[:5000]}
            ],
            "temperature": 0.3
        }
    )
    return response.json()["choices"][0]["message"]["content"]


# ============================================================================
# MAIN
# ============================================================================

def test_connection():
    """Test OpenCTI and OpenAI connections."""
    print("=" * 60)
    print("CONNECTION TEST")
    print("=" * 60)

    # Test OpenCTI
    print(f"\n[1] Testing OpenCTI connection...")
    print(f"    URL: {OPENCTI_URL}")
    try:
        result = graphql_query("""
            query {
                about {
                    version
                }
            }
        """)
        if result.get("data", {}).get("about", {}).get("version"):
            version = result["data"]["about"]["version"]
            print(f"    SUCCESS - OpenCTI version: {version}")
        else:
            print(f"    ERROR - Unexpected response: {result}")
            return False
    except Exception as e:
        print(f"    FAILED - {e}")
        return False

    # Test OpenCTI query
    print(f"\n[2] Testing OpenCTI query (media reports)...")
    try:
        result = graphql_query("""
            query {
                reports(first: 1, filters: {
                    mode: and,
                    filters: [{key: "report_types", values: ["media-report"], operator: eq}],
                    filterGroups: []
                }) {
                    edges { node { id, name } }
                }
            }
        """)
        count = len(result.get("data", {}).get("reports", {}).get("edges", []))
        if count > 0:
            name = result["data"]["reports"]["edges"][0]["node"]["name"][:50]
            print(f"    SUCCESS - Found media reports (e.g., '{name}...')")
        else:
            print(f"    WARNING - No media reports found (query works, but no data)")
    except Exception as e:
        print(f"    FAILED - {e}")
        return False

    # Test OpenAI
    print(f"\n[3] Testing OpenAI connection...")
    try:
        response = requests.post(
            "https://api.openai.com/v1/chat/completions",
            headers={"Authorization": f"Bearer {OPENAI_API_KEY}", "Content-Type": "application/json"},
            json={
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": "Say 'OK' if you can read this."}],
                "max_tokens": 10
            }
        )
        if response.ok:
            reply = response.json()["choices"][0]["message"]["content"]
            print(f"    SUCCESS - OpenAI responded: '{reply.strip()}'")
        else:
            print(f"    FAILED - HTTP {response.status_code}: {response.text[:100]}")
            return False
    except Exception as e:
        print(f"    FAILED - {e}")
        return False

    # Test label
    print(f"\n[4] Testing label access ('{LABEL_ENRICHED}')...")
    try:
        label_id = find_or_create_label(LABEL_ENRICHED)
        if label_id:
            print(f"    SUCCESS - Label ID: {label_id}")
        else:
            print(f"    WARNING - Could not find/create label")
    except Exception as e:
        print(f"    FAILED - {e}")
        return False

    print(f"\n{'=' * 60}")
    print("ALL TESTS PASSED - Ready to process reports!")
    print("=" * 60)
    return True


def process_reports(limit: int = BATCH_SIZE, auto_apply: bool = True):
    """Main processing function."""
    print(f"Fetching unprocessed media reports...")

    reports = get_unprocessed_media_reports(limit)
    print(f"Found {len(reports)} reports to process")

    if not reports:
        return

    label_id = find_or_create_label(LABEL_ENRICHED)
    if not label_id:
        print("ERROR: Could not create label")
        return

    for report in reports:
        print(f"\n{'='*60}")
        print(f"Processing: {report['name'][:60]}")
        print(f"URL: {report['external_url'][:60]}")

        # Fetch content
        content = fetch_article_content(report["external_url"])
        if not content:
            print("  SKIP: Could not fetch content")
            add_label_to_report(report["id"], label_id)
            continue

        # Check relevance
        relevance = call_openai(RELEVANCE_CHECK_PROMPT, content)
        if "GENERIC" in relevance.upper():
            print("  DELETE: Not threat intel")
            if delete_report(report["id"]):
                print("  Deleted from OpenCTI")
            else:
                print("  Failed to delete, adding label instead")
                add_label_to_report(report["id"], label_id)
            continue

        # Generate summary
        summary = call_openai(SUMMARY_PROMPT, content)
        print(f"  Summary: {summary[:100]}...")

        # Extract entities
        entity_json = call_openai(ENTITY_EXTRACTION_PROMPT, content)
        try:
            match = re.search(r'\{[\s\S]*\}', entity_json)
            extracted = json.loads(match.group()) if match else {}
        except:
            extracted = {}

        # Match to OpenCTI
        matches = []
        type_map = {
            "threat_actors": "Intrusion-Set",
            "malware": "Malware",
            "countries": "Country",
            "sectors": "Sector",
            "vulnerabilities": "Vulnerability"
        }

        for field, octi_type in type_map.items():
            for name in extracted.get(field, []):
                result = search_entity(name, octi_type)
                if result:
                    matches.append({**result, "type": field, "extracted": name})

        print(f"  Matched {len(matches)} entities:")
        for m in matches:
            print(f"    - {m['type']}: {m['name']} ({m['confidence']:.0%})")

        # Apply if auto or confirmed
        if auto_apply:
            high_conf = [m for m in matches if m["confidence"] >= AUTO_CONFIDENCE_THRESHOLD]
            print(f"  Auto-applying {len(high_conf)} high-confidence matches...")

            update_report_description(report["id"], summary)
            for m in high_conf:
                add_entity_to_report(report["id"], m["id"])
            add_label_to_report(report["id"], label_id)
            print("  Done!")

        time.sleep(1)  # Rate limit

    print(f"\n{'='*60}")
    print("Processing complete!")


def main():
    parser = argparse.ArgumentParser(description="OpenCTI Media Report Enrichment")
    parser.add_argument("--test", action="store_true", help="Test OpenCTI and OpenAI connections")
    parser.add_argument("--limit", type=int, default=BATCH_SIZE, help="Reports to process")
    parser.add_argument("--no-auto", action="store_true", help="Don't auto-apply")
    args = parser.parse_args()

    if args.test:
        test_connection()
    else:
        process_reports(limit=args.limit, auto_apply=not args.no_auto)


if __name__ == "__main__":
    main()
