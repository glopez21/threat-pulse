# RAG-Powered Threat Intel Q&A

> **Feature**: Natural-language question answering over the threat intelligence knowledge graph using Retrieval-Augmented Generation (RAG).

| Field | Value |
|-------|-------|
| **Impact** | ★★★ (High — new user-facing capability) |
| **Effort** | 3/5 |
| **Risk** | 🟢 Low |
| **New Service** | `backend/rag-service/` |
| **Dependencies** | Ollama (`llama3.2` or `mistral`), Neo4j (existing), `graph-service` (existing) |

---

## 1. Overview

SOC analysts currently navigate the threat graph through pre-built dashboards and fixed API endpoints. This feature adds a conversational Q&A interface that lets analysts ask arbitrary questions in natural language and receive answers synthesized from the Neo4j knowledge graph using a local LLM (Ollama).

The system classifies each question, generates a Cypher query, executes it against Neo4j, then feeds the results back to the LLM for a natural-language answer with citations. All Q&A sessions are persisted so analysts can review conversation history.

**Key capabilities:**
- Free-form natural language questions about threats, IPs, hosts, users, processes, events
- Automatic Cypher query generation from natural language
- Streaming responses for real-time UX
- Session-based conversation history
- Schema-aware query generation (LLM sees current Neo4j labels, properties, and relationship types)
- Answer citations linking back to source graph nodes

---

## 2. Architecture

```
┌───────────────────────────────────────────────────────────────────────────────┐
│                              Frontend (React SPA)                              │
│                                                                                │
│  ┌──────────────────────────────────────────────────────────────────────────┐ │
│  │  /threat-qa  Page                                                         │ │
│  │                                                                            │ │
│  │  ┌──────────────┐  ┌──────────────────┐  ┌───────────────────────────┐   │ │
│  │  │ Suggested    │  │ Chat Message      │  │ Answer Panel             │   │ │
│  │  │ Questions    │  │ Stream            │  │ ┌─────────────┐ ┌─────┐  │   │ │
│  │  │ (chips)      │  │ (markdown +       │  │ │ Data Table  │ │Graph│  │   │ │
│  │  │              │  │  citations)       │  │ │ (Cypher     │ │Vis  │  │   │ │
│  │  └──────────────┘  └──────────────────┘  │ │  results)   │ │     │  │   │ │
│  │                                            │ └─────────────┘ └─────┘  │   │ │
│  │  ┌──────────────┐  ┌──────────────────┐  └───────────────────────────┘   │ │
│  │  │ Session List │  │ Input Box        │                                    │ │
│  │  │ (sidebar)    │  │ + Send Button    │                                    │ │
│  │  └──────────────┘  └──────────────────┘                                    │ │
│  └──────────────────────────────────────────────────────────────────────────┘ │
└────────────────────────────────┬──────────────────────────────────────────────┘
                                 │ HTTPS /api/rag/*
                                 │
┌────────────────────────────────▼──────────────────────────────────────────────┐
│                           Traefik API Gateway                                  │
│                   PathPrefix: /api/rag → rag-service:8000                      │
└────────────────────────────────┬──────────────────────────────────────────────┘
                                 │
┌────────────────────────────────▼──────────────────────────────────────────────┐
│                         rag-service (Python/FastAPI)                           │
│                                                                                │
│  ┌──────────────────────────────────────────────────────────────────────────┐  │
│  │  Request Pipeline                                                         │  │
│  │                                                                            │  │
│  │  ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────────┐        │  │
│  │  │  Query   │───▶│  Query   │───▶│  Cypher  │───▶│  Neo4j       │        │  │
│  │  │  Router  │    │Classifier│    │Generator │    │  Executor    │        │  │
│  │  └──────────┘    └──────────┘    └──────────┘    └──────┬───────┘        │  │
│  │       │                                                  │                │  │
│  │       │  ┌──────────────┐                               │                │  │
│  │       │  │  Schema      │◀──────────────────────────────┤                │  │
│  │       │  │  Provider    │   (returns Neo4j schema)      │                │  │
│  │       │  └──────────────└                               │                │  │
│  │       │                                                 ▼                │  │
│  │       │                                         ┌──────────────┐        │  │
│  │       │                                         │  Answer      │        │  │
│  │       └────────────────────────────────────────▶│  Synthesizer │        │  │
│  │                                                  └──────┬───────┘        │  │
│  │                                                         │                │  │
│  │                                                  ┌──────▼───────┐        │  │
│  │                                                  │   Ollama     │        │  │
│  │                                                  │   (LLM)      │        │  │
│  │                                                  └──────────────┘        │  │
│  │                                                                            │  │
│  │  ┌──────────────────────────────────────────────────────────────────────┐  │  │
│  │  │  Session Manager (sessions stored in PostgreSQL via rag-service DB)  │  │  │
│  │  └──────────────────────────────────────────────────────────────────────┘  │  │
│  └──────────────────────────────────────────────────────────────────────────┘  │
└────────────────────────────────┬──────────────────────────────────────────────┘
                                 │
          ┌──────────────────────┼──────────────────────┐
          │                      │                      │
          ▼                      ▼                      ▼
   ┌─────────────┐      ┌──────────────┐      ┌──────────────┐
   │   Neo4j     │      │  PostgreSQL  │      │   Ollama     │
   │  (Graph)    │      │  (Sessions)  │      │  (LLM API)   │
   │             │      │              │      │              │
   │ • IP nodes  │      │ • sessions   │      │ • /api/chat  │
   │ • Host nodes│      │ • messages   │      │ • /api/tags  │
   │ • User nodes│      │              │      │              │
   │ • Event     │      │              │      │              │
   │   nodes     │      │              │      │              │
   │ • Threat    │      │              │      │              │
   │   nodes     │      │              │      │              │
   └─────────────┘      └──────────────┘      └──────────────┘
```

### Data Flow (Detailed)

```
User Question
    │
    ▼
[1] Query Router ─── Is it a graph question? ─── No ──▶ Fallback: LLM-only answer
    │                                                   (open-ended, non-graph)
    │ Yes
    ▼
[2] Query Classifier ──▶ Determines question type:
    │                       • graph_query
    │                       • factual_lookup
    │                       • historical_trend
    │                       • open_ended
    │                       • metric
    │
    ▼
[3] Schema Provider ──▶ Queries Neo4j for:
    │                       • CALL db.labels()         → node labels
    │                       • CALL db.schema.visualization() → rel types
    │                       • MATCH ... RETURN keys()  → property names per label
    │
    ▼
[4] Cypher Generator ──▶ Constructs LLM prompt with:
    │                        • System prompt (rules, constraints)
    │                        • Schema (labels, properties, relationships)
    │                        • Few-shot examples
    │                        • User question
    │                    ──▶ Calls Ollama /api/chat
    │                    ◀── Receives Cypher query string
    │
    ▼
[5] Cypher Validator ──▶ Parses and validates Cypher syntax
    │                    (basic checks: MATCH/RETURN present, no write ops)
    │
    ▼
[6] Neo4j Executor ──▶ Runs Cypher against Neo4j
    │                ◀── Returns records (list of dicts)
    │
    ▼
[7] Answer Synthesizer ──▶ Constructs prompt with:
    │                        • Original question
    │                        • Cypher query (shown to user)
    │                        • Query results (as JSON)
    │                        • Instructions for natural language + citations
    │                    ──▶ Calls Ollama /api/chat (streaming)
    │                    ◀── Streams answer tokens to client
    │
    ▼
[8] Response ──▶ JSON with:
                    • answer (markdown string)
                    • cypher_query (string)
                    • results (list of dicts)
                    • citations (list of node IDs)
                    • processing_time_ms (int)
```

### Pipeline Component Responsibilities

| Component | File | Responsibility |
|-----------|------|----------------|
| Query Router | `app/pipeline/router.py` | First-pass classification: graph vs non-graph |
| Query Classifier | `app/pipeline/classifier.py` | Detailed question type classification |
| Schema Provider | `app/pipeline/schema_provider.py` | Introspects Neo4j for current schema |
| Cypher Generator | `app/pipeline/cypher_generator.py` | LLM call + prompt construction for Cypher |
| Cypher Validator | `app/pipeline/cypher_validator.py` | Syntax and safety validation |
| Neo4j Executor | `app/pipeline/neo4j_executor.py` | Runs Cypher queries, returns results |
| Answer Synthesizer | `app/pipeline/synthesizer.py` | LLM call + prompt for natural language answer |
| Session Manager | `app/services/session_manager.py` | CRUD for Q&A sessions and messages |

---

## 3. Query Classification

### Question Types

| Type | Description | Routing Logic | Handler |
|------|-------------|---------------|---------|
| `graph_query` | Questions about relationships, paths, connections between entities. _e.g., "What IPs does host webserver01 connect to?"_ | Contains relationship keywords: _connect, relate, graph, path, relationship, linked, associated_ | Cypher generation → Neo4j execution → Answer synthesis |
| `factual_lookup` | Questions about specific entity properties. _e.g., "What is the threat level of IP 10.0.0.45?"_ | Contains lookup keywords: _what is, show me, details, properties, attributes, info about_ AND entity reference | Cypher generation (simple MATCH) → Neo4j → Answer synthesis |
| `historical_trend` | Time-series questions about events over time. _e.g., "How many critical events in the last 24 hours?"_ | Contains time keywords: _over time, trend, history, last hour, yesterday, this week, count of events_ | Cypher generation (aggregate + time filter) → Neo4j → Answer synthesis |
| `open_ended` | Non-graph questions about security concepts. _e.g., "What is a good mitigation for ransomware?"_ | No entity or relationship keywords; generic security vocabulary | Bypass graph pipeline → Direct LLM answer (no citations) |
| `metric` | Aggregate/count questions. _e.g., "How many unique IPs are marked as threats?"_ | Contains aggregation keywords: _count, how many, total, number of, sum, average_ | Cypher generation (aggregate) → Neo4j → Answer synthesis |

### Classification Prompt

The classifier is a lightweight LLM call using a short prompt:

```
You are a query classifier for a cybersecurity knowledge graph.
Classify the following question into exactly one of these types:

- graph_query: asks about connections, paths, or relationships between entities
- factual_lookup: asks for properties/details of a specific entity
- historical_trend: asks about events over a time period
- metric: asks for counts, totals, or aggregates
- open_ended: general security knowledge question

Respond with ONLY the type name, nothing else.

Question: {user_question}
```

### Fallback Strategy

If the Cypher generator produces invalid output (non-parseable, empty, or contains write operations), the pipeline falls back to:
1. Retry once with a corrected prompt including the error message.
2. If retry also fails, respond with a plain-language explanation that the question could not be translated to a graph query and offer alternative phrasings.

---

## 4. API Contracts

### 4.1 `POST /api/rag/ask`

Primary endpoint for asking questions. Supports both streaming and non-streaming modes.

**Request:**

```json
{
  "session_id": "uuid-or-null",
  "question": "What IPs are connected to host webserver01?",
  "stream": true
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `session_id` | `string \| null` | No | Existing session ID. `null` or absent creates a new session. |
| `question` | `string` | Yes | The natural language question. |
| `stream` | `boolean` | No | If `true`, response is Server-Sent Events (SSE). Default: `false`. |

**Non-streaming Response (200):**

```json
{
  "session_id": "550e8400-e29b-41d4-a716-446655440000",
  "message_id": "660e8400-e29b-41d4-a716-446655440001",
  "answer": "Host **webserver01** (IP: 192.168.1.100) has been observed connecting to **3 IPs**:\n\n| Target IP | First Seen | Last Seen |\n|-----------|------------|-----------|\n| 10.0.0.1 | 2026-05-20T10:00:00Z | 2026-05-21T15:30:00Z |\n| 10.0.0.2 | 2026-05-19T08:15:00Z | 2026-05-21T12:00:00Z |\n| 203.0.113.5 | 2026-05-21T14:00:00Z | 2026-05-21T14:00:00Z |\n\n⚠️ **203.0.113.5** is flagged as a known threat (confidence: 85%).[citation:threat:203.0.113.5]",
  "cypher_query": "MATCH (h:Node {id: 'host:webserver01'})-[r:ASSOCIATED_WITH]->(ip:IP) RETURN ip.id AS target_ip, ip.address AS address, r.first_seen AS first_seen, r.last_seen AS last_seen",
  "results": [
    {"target_ip": "ip:10.0.0.1", "address": "10.0.0.1", "first_seen": "2026-05-20T10:00:00Z", "last_seen": "2026-05-21T15:30:00Z"},
    {"target_ip": "ip:10.0.0.2", "address": "10.0.0.2", "first_seen": "2026-05-19T08:15:00Z", "last_seen": "2026-05-21T12:00:00Z"},
    {"target_ip": "ip:203.0.113.5", "address": "203.0.113.5", "first_seen": "2026-05-21T14:00:00Z", "last_seen": "2026-05-21T14:00:00Z"}
  ],
  "citations": [
    {"node_id": "host:webserver01", "label": "webserver01", "type": "Host"},
    {"node_id": "threat:203.0.113.5", "label": "203.0.113.5", "type": "Threat"}
  ],
  "question_type": "graph_query",
  "processing_time_ms": 2847
}
```

**Streaming Response (200, `Content-Type: text/event-stream`):**

```
event: metadata
data: {"session_id": "550e8400-...", "question_type": "graph_query"}

event: cypher
data: {"cypher_query": "MATCH (h:Node ..."}

event: token
data: {"text": "Host "}

event: token
data: {"text": "**webserver01**"}

event: token
data: {"text": " has been observed..."}

event: results
data: {"results": [...], "citations": [...]}

event: done
data: {"processing_time_ms": 2847}
```

| Event | Description |
|-------|-------------|
| `metadata` | Session ID and question type classification. |
| `cypher` | The generated Cypher query (sent before results so UI can show it). |
| `token` | Individual text tokens of the answer. |
| `results` | Raw Cypher results and citations (sent after answer is complete). |
| `done` | Final metadata including processing time. |
| `error` | Error message if pipeline fails at any stage. |

### 4.2 `GET /api/rag/sessions/{id}/history`

Retrieves the full message history for a Q&A session.

**Response (200):**

```json
{
  "session_id": "550e8400-...",
  "created_at": "2026-05-21T10:00:00Z",
  "updated_at": "2026-05-21T10:05:00Z",
  "message_count": 5,
  "messages": [
    {
      "message_id": "660e8400-...",
      "role": "user",
      "content": "What IPs are connected to host webserver01?",
      "timestamp": "2026-05-21T10:00:00Z"
    },
    {
      "message_id": "660e8400-...",
      "role": "assistant",
      "content": "Host **webserver01**...",
      "cypher_query": "MATCH ...",
      "results": [...],
      "citations": [...],
      "question_type": "graph_query",
      "timestamp": "2026-05-21T10:00:03Z"
    }
  ]
}
```

### 4.3 `GET /api/rag/sessions`

Lists all sessions for the authenticated user.

**Response (200):**

```json
{
  "sessions": [
    {
      "session_id": "550e8400-...",
      "title": "webserver01 investigation",
      "message_count": 5,
      "created_at": "2026-05-21T10:00:00Z",
      "updated_at": "2026-05-21T10:05:00Z"
    }
  ],
  "total": 12
}
```

Session titles are auto-generated from the first question using the LLM.

### 4.4 `POST /api/rag/schema` (Internal)

Called by the pipeline to get the current Neo4j schema. Not exposed publicly (but available for debugging).

**Request:** (empty body)

**Response (200):**

```json
{
  "node_labels": [
    {
      "label": "IP",
      "count": 1542,
      "properties": ["address", "first_seen", "malicious", "confidence", "threat_names"]
    },
    {
      "label": "Host",
      "count": 89,
      "properties": ["name", "first_seen", "os", "ip_address"]
    },
    {
      "label": "User",
      "count": 234,
      "properties": ["name", "first_seen", "department", "role"]
    },
    {
      "label": "Process",
      "count": 456,
      "properties": ["name", "first_seen", "path", "hash"]
    },
    {
      "label": "Event",
      "count": 12893,
      "properties": ["event_type", "severity", "timestamp", "source_ip", "dest_ip"]
    },
    {
      "label": "Threat",
      "count": 312,
      "properties": ["value", "malicious", "confidence", "threat_names", "first_seen"]
    }
  ],
  "edge_types": [
    { "type": "FROM_SOURCE", "description": "Event originated from source IP" },
    { "type": "CONNECTS_TO", "description": "Source IP connected to destination IP" },
    { "type": "ASSOCIATED_WITH", "description": "IP associated with host" },
    { "type": "LOGGED_INTO", "description": "User logged into host" },
    { "type": "RUNS", "description": "Host runs process" },
    { "type": "TRIGGERED_THREAT", "description": "Event triggered a threat intelligence match" }
  ],
  "neo4j_connected": true
}
```

### 4.5 `DELETE /api/rag/sessions/{id}`

Deletes a session and all its messages.

**Response (200):**

```json
{
  "deleted": true,
  "session_id": "550e8400-..."
}
```

---

## 5. LLM Prompts

### 5.1 Cypher Generation System Prompt

```
You are a Neo4j Cypher query generator for a cybersecurity threat intelligence knowledge graph.
Your task is to translate natural language questions into valid Cypher queries.

## Schema

The graph uses a single `:Node` label on all nodes with additional secondary labels for entity types.

=== NODE LABELS AND PROPERTIES ===

{schema_json}

=== RELATIONSHIP TYPES ===

{relationship_types}

## RULES

1. Always use the `:Node` label in MATCH clauses (e.g., `MATCH (n:Node)`).
2. Filter by secondary label using: `WHERE 'IP' IN labels(n)` or `WHERE n.id STARTS WITH 'ip:'`.
3. Node IDs follow the pattern: `{type}:{value}` — e.g., `ip:192.168.1.1`, `host:webserver01`, `event:abc123`.
4. NEVER use write operations (CREATE, SET, DELETE, MERGE, DETACH). Read-only only.
5. Use parameterized queries with `$param` syntax where appropriate.
6. For time-based queries, use the `timestamp` property on Event nodes (ISO 8601 format).
7. Limit results to 100 unless the question asks for more/fewer.
8. Return meaningful column aliases using `AS`.
9. If the question cannot be answered with the available schema, respond with ONLY: "UNANSWERABLE: <reason>"

## OUTPUT FORMAT

Respond with ONLY the Cypher query. No explanations, no markdown formatting, no backticks.

## FEW-SHOT EXAMPLES

### Example 1
Question: "What IPs does host webserver01 connect to?"
Cypher:
MATCH (h:Node {id: 'host:webserver01'})-[:ASSOCIATED_WITH]->(ip:Node)
WHERE 'IP' IN labels(ip)
RETURN ip.id AS ip_address, ip.address AS address, ip.first_seen AS first_seen
LIMIT 100

### Example 2
Question: "Which users have logged into hosts associated with malicious IPs?"
Cypher:
MATCH (threat:Node)
WHERE 'Threat' IN labels(threat) AND threat.malicious = true
MATCH (threat)<-[:TRIGGERED_THREAT]-(event:Node)
WHERE 'Event' IN labels(event)
MATCH (event)-[:FROM_SOURCE]->(ip:Node)
WHERE 'IP' IN labels(ip)
MATCH (ip)-[:ASSOCIATED_WITH]->(host:Node)
WHERE 'Host' IN labels(host)
MATCH (user:Node)-[:LOGGED_INTO]->(host)
WHERE 'User' IN labels(user)
RETURN DISTINCT user.id AS user_id, user.name AS user_name, host.id AS host_id, threat.id AS threat_id
LIMIT 100

### Example 3
Question: "How many critical events have been logged in the last 24 hours?"
Cypher:
MATCH (n:Node)
WHERE 'Event' IN labels(n) AND n.severity = 'critical' AND n.timestamp >= datetime() - duration('P1D')
RETURN count(n) AS critical_event_count

### Example 4
Question: "Show me all threat intelligence matches for IP 10.0.0.45"
Cypher:
MATCH (ip:Node {id: 'ip:10.0.0.45'})
WHERE 'IP' IN labels(ip)
OPTIONAL MATCH (ip)<-[:FROM_SOURCE]-(event:Node)
WHERE 'Event' IN labels(event)
OPTIONAL MATCH (event)-[:TRIGGERED_THREAT]->(threat:Node)
WHERE 'Threat' IN labels(threat)
RETURN ip.id AS ip_address, ip.address AS address,
       collect(DISTINCT {event_id: event.id, event_type: event.event_type, timestamp: event.timestamp}) AS events,
       collect(DISTINCT {threat_id: threat.id, threat_name: threat.threat_names, confidence: threat.confidence}) AS threat_matches
LIMIT 100

### Example 5
Question: "What is the full path between user jdoe and threat IP 203.0.113.5?"
Cypher:
MATCH path = (start:Node {id: 'user:jdoe'})-[*1..5]-(end:Node {id: 'ip:203.0.113.5'})
WHERE 'User' IN labels(start) AND ('IP' IN labels(end) OR 'Threat' IN labels(end))
RETURN [node IN nodes(path) | {id: node.id, labels: labels(node)}] AS path_nodes,
       [rel IN relationships(path) | type(rel)] AS path_relationships
LIMIT 10
```

### 5.2 Answer Synthesis Prompt

```
You are a cybersecurity SOC analyst assistant. You are given a user's question, the Cypher query that was used to retrieve data from a threat intelligence knowledge graph, and the query results.

Your task: Write a clear, concise natural language answer based on the results. Use markdown formatting. When you reference specific nodes or entities, append a citation marker like [citation:node_id].

## Rules
1. Only use information from the provided results. Do not make up data.
2. If results are empty, say "No matching data found" and suggest alternative queries.
3. Format tabular data as markdown tables.
4. Highlight important findings with **bold** or ⚠️ emoji.
5. Include the citation markers for specific entities: [citation:host:webserver01]
6. Be concise — SOC analysts need answers fast.

## Input

User question:
{question}

Cypher query:
```cypher
{cypher_query}
```

Query results (JSON):
```json
{results_json}
```
```

### 5.3 Session Title Generation Prompt

```
Generate a short title (max 6 words) for a SOC analyst's Q&A session based on their first question.

Question: {first_question}

Respond with ONLY the title, no quotes, no punctuation.
```

---

## 6. Answer Synthesis

### Pipeline: Cypher Results → Natural Language

The answer synthesis step runs in the `AnswerSynthesizer` class. It takes the raw Cypher results (a list of dicts) and transforms them into a natural language answer with citations.

**Processing steps:**

1. **Truncation**: If results exceed 100 rows, truncate and append a note: `_Showing 100 of {total} results._`
2. **Prompt construction**: The synthesizer injects the question, Cypher query, and results JSON into the answer synthesis prompt template.
3. **LLM call**: Calls Ollama `/api/chat` with the prompt. In streaming mode, tokens are forwarded directly to the SSE response.
4. **Citation extraction**: After the answer is generated, the synthesizer parses `[citation:...]` markers from the text. It cross-references these against the known results to build the `citations` array in the response.
5. **Caching**: Results and answers are cached in Redis (keyed by a hash of the question + schema fingerprint) for 5 minutes to handle repeated queries.

### Citation Format

Citations appear in the answer text as `[citation:node_id]` and are resolved to structured objects in the API response:

| Answer Text | Citation Object |
|-------------|----------------|
| `...flagged as malicious[citation:threat:203.0.113.5]` | `{"node_id": "threat:203.0.113.5", "label": "203.0.113.5", "type": "Threat"}` |

### Error Handling

| Failure Mode | Behavior |
|-------------|----------|
| Neo4j connection down | Return error: "Graph database unavailable. Please try again later." |
| Cypher syntax error | Retry once with error context in prompt. If still fails, return error with generated Cypher for debugging. |
| LLM timeout (>30s) | Abort and return partial results if any tokens were generated. |
| Empty results | Respond with "No data found matching your query" and show the generated Cypher so the user can refine. |
| Write operation detected | Reject and return error: "Write operations are not allowed." |

---

## 7. Frontend Design

### Page: `/threat-qa`

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  ◀ Threat Pulse  ● ○ ○                               [🔔] [Analyst ▼]       │
├──────────────────────────────────────────────────────────────────────────────┤
│ ┌──────────────┐  ┌────────────────────────────────────────────────────────┐ │
│ │  💬 Q&A      │  │                                                        │ │
│ │  Sessions    │  │  ┌──────────────────────────────────────────────────┐  │ │
│ │              │  │  │  Suggested Questions                              │  │ │
│ │  ► Today     │  │  │                                                    │  │ │
│ │    ├─ web... │  │  │  [What IPs does host webserver01 connect to?]     │  │ │
│ │    ├─ thre.. │  │  │  [Which users logged into malicious hosts?]       │  │ │
│ │    ├─ crit.. │  │  │  [How many critical events in last 24h?]          │  │ │
│ │              │  │  │  [Show path from user jdoe to threat IP]          │  │ │
│ │  ► Yesterday │  │  └──────────────────────────────────────────────────┘  │ │
│ │    ├─ ip..   │  │                                                        │ │
│ │    ├─ hos..  │  │  ┌──────────────────────────────────────────────────┐  │ │
│ │              │  │  │  Chat (session: webserver01 investigation)        │  │ │
│ │  ► Last Week │  │  │                                                    │  │ │
│ │    ├─ dom..  │  │  │  ┌──────────────────────────────────────────────┐ │  │ │
│ │    └─ mit..  │  │  │  │ [User] What IPs does host webserver01        │ │  │ │
│ │              │  │  │  │         connect to?                          │ │  │ │
│ │  [+ New      │  │  │  └──────────────────────────────────────────────┘ │  │ │
│ │   Session]   │  │  │                                                    │  │ │
│ │              │  │  │  ┌──────────────────────────────────────────────┐ │  │ │
│ └──────────────┘  │  │  │ [Bot] Host **webserver01** connects to the  │ │  │ │
│                    │  │  │ following IPs:                              │ │  │ │
│                    │  │  │                                              │ │  │ │
│                    │  │  │  ┌──────────────────────────────────────┐   │ │  │ │
│                    │  │  │  │ │ Target IP    │ First Seen          │   │ │  │ │
│                    │  │  │  │ │──────────────│─────────────────────│   │ │  │ │
│                    │  │  │  │ │ 10.0.0.1     │ 2026-05-20 10:00    │   │ │  │ │
│                    │  │  │  │ │ 10.0.0.2     │ 2026-05-19 08:15    │   │ │  │ │
│                    │  │  │  │ │ 203.0.113.5  │ 2026-05-21 14:00    │   │ │  │ │
│                    │  │  │  │ └──────────────────────────────────────┘   │ │  │ │
│                    │  │  │  │                                              │ │  │ │
│                    │  │  │  │ ⚠️ **203.0.113.5** is flagged as a known   │ │  │ │
│                    │  │  │  │ threat (85% confidence).                    │ │  │ │
│                    │  │  │  │                                              │ │  │ │
│                    │  │  │  │ ┌──────────────────────────────────────────┐│ │  │ │
│                    │  │  │  │ │        ⬡ 10.0.0.1                      ││ │  │ │
│                    │  │  │  │ │       /                                ││ │  │ │
│                    │  │  │  │ │  ⬡ webserver01 ─── ⬡ 10.0.0.2        ││ │  │ │
│                    │  │  │  │ │       \                                ││ │  │ │
│                    │  │  │  │ │        ⬡ 203.0.113.5  🔴             ││ │  │ │
│                    │  │  │  │ └──────────────────────────────────────────┘│ │  │ │
│                    │  │  │  │                                              │ │  │ │
│                    │  │  │  │ Generated query: `MATCH (h:Node...`         │ │  │ │
│                    │  │  │  │ [Copy] [Run in Graph] [📋 3 results]        │ │  │ │
│                    │  │  │  └──────────────────────────────────────────────┘ │  │ │
│                    │  │  │                                                    │  │ │
│                    │  │  │  ┌──────────────────────────────────────────────┐ │  │ │
│                    │  │  │  │ [User] Which users logged into hosts         │ │  │ │
│                    │  │  │  │         associated with malicious IPs?       │ │  │ │
│                    │  │  │  └──────────────────────────────────────────────┘ │  │ │
│                    │  │  │  ┌──────────────────────────────────────────────┐ │  │ │
│                    │  │  │  │ [Bot] Analyzing...                           │ │  │ │
│                    │  │  │  │  ████████░░░░░░  (streaming answer...)       │ │  │ │
│                    │  │  │  └──────────────────────────────────────────────┘ │  │ │
│                    │  │  │                                                    │  │ │
│                    │  │  │  ┌──────────────────────────────────────────┐     │  │ │
│                    │  │  │  │  Type your question here...      [Send ▶]│     │  │ │
│                    │  │  │  └──────────────────────────────────────────┘     │  │ │
│                    │  │  └──────────────────────────────────────────────────┘  │ │
│                    └────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Wireframe Components

| Region | Component | Description |
|--------|-----------|-------------|
| Left sidebar | Session List | Collapsible list of past Q&A sessions grouped by date. Click to load history. "New Session" button. |
| Top | Suggested Questions | 4-6 clickable chip buttons that auto-fill common questions to help new users. |
| Center | Chat Area | Scrollable message list. User messages right-aligned, bot messages left-aligned. Bot messages show answer text, data tables, ASCII graph, and Cypher query. |
| Bottom | Input Bar | Text input with send button. Disabled while streaming. Keyboard shortcut: Enter to send. |
| Bot Message | Data Table | Rendered from Cypher results. Sortable columns. Paginated if >20 rows. |
| Bot Message | ASCII Graph | Simple visual graph showing queried nodes and their immediate neighbors. Rendered with Canvas or SVG (simple D3.js force layout). |
| Bot Message | Query Display | Collapsible `<details>` element showing the generated Cypher query with Copy and "Open in Network Graph" buttons. |

### Frontend Components (New)

| Component | File | Responsibility |
|-----------|------|----------------|
| `ThreatQA.tsx` | `pages/ThreatQA.tsx` | Main page component, manages session state |
| `ChatMessage.tsx` | `components/rag/ChatMessage.tsx` | Renders a single message (user or assistant) |
| `ChatInput.tsx` | `components/rag/ChatInput.tsx` | Input bar with send button |
| `SessionList.tsx` | `components/rag/SessionList.tsx` | Sidebar session list |
| `SuggestedQuestions.tsx` | `components/rag/SuggestedQuestions.tsx` | Question chip buttons |
| `DataTable.tsx` | `components/rag/DataTable.tsx` | Tabular rendering of Cypher results |
| `Minigraph.tsx` | `components/rag/Minigraph.tsx` | Small graph visualization for answers |
| `CypherDisplay.tsx` | `components/rag/CypherDisplay.tsx` | Collapsible Cypher query with copy/open buttons |
| `types/rag.ts` | `types/rag.ts` | TypeScript interfaces for RAG API responses |

### State Management

The page uses React state + `@tanstack/react-query` for API calls. Streaming is handled via the Fetch API's `ReadableStream`:

```typescript
// Pseudocode for SSE consumption
async function streamAnswer(question: string, sessionId: string | null) {
  const response = await fetch('/api/rag/ask', {
    method: 'POST',
    body: JSON.stringify({ question, session_id: sessionId, stream: true }),
    headers: { 'Content-Type': 'application/json' },
  })
  const reader = response.body!.getReader()
  const decoder = new TextDecoder()

  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    const chunk = decoder.decode(value)
    // Parse SSE events: event: xxx\ndata: {...}\n\n
    // Update state accordingly
  }
}
```

### Routing

The `/threat-qa` page is added to the existing `App.tsx` route list:

```typescript
<Route path="/threat-qa" element={<ThreatQA />} />
```

A new sidebar entry is added to `Layout.tsx`:

```typescript
{ to: '/threat-qa', label: 'Threat Q&A', icon: FiMessageCircle }
```

---

## 8. File Manifest

### New Service: `backend/rag-service/`

```
backend/rag-service/
├── Dockerfile
├── requirements.txt
├── .env.example
├── app/
│   ├── __init__.py
│   ├── main.py                          # FastAPI app, lifespan, CORS, router includes
│   ├── core/
│   │   ├── __init__.py
│   │   ├── config.py                    # Settings: Ollama URL, Neo4j creds, Redis URL, DB URL
│   │   └── database.py                  # SQLAlchemy async engine + session for PostgreSQL
│   ├── models/
│   │   ├── __init__.py
│   │   ├── db.py                        # SQLAlchemy models: Session, Message
│   │   └── api.py                       # Pydantic models: AskRequest, AskResponse, SessionHistory, etc.
│   ├── api/
│   │   ├── __init__.py
│   │   └── v1/
│   │       ├── __init__.py
│   │       ├── ask.py                   # POST /api/rag/ask (streaming + non-streaming)
│   │       ├── sessions.py              # GET /api/rag/sessions, GET/DELETE /api/rag/sessions/{id}
│   │       └── schema.py                # POST /api/rag/schema (internal)
│   ├── pipeline/
│   │   ├── __init__.py
│   │   ├── router.py                    # QueryRouter: first-pass graph vs non-graph
│   │   ├── classifier.py                # QueryClassifier: question type detection
│   │   ├── schema_provider.py           # SchemaProvider: Neo4j introspection
│   │   ├── cypher_generator.py          # CypherGenerator: LLM prompt + Ollama call
│   │   ├── cypher_validator.py          # CypherValidator: parse + safety checks
│   │   ├── neo4j_executor.py            # Neo4jExecutor: run Cypher, return records
│   │   └── synthesizer.py               # AnswerSynthesizer: LLM natural language + citations
│   ├── services/
│   │   ├── __init__.py
│   │   ├── session_manager.py           # SessionManager: CRUD for sessions/messages
│   │   ├── ollama_client.py             # OllamaClient: HTTP client for Ollama API
│   │   └── cache.py                     # Redis cache for schema + answer caching
│   └── prompts/
│       ├── __init__.py
│       ├── cypher_system.txt            # Cypher generation system prompt (from §5.1)
│       ├── classify.txt                 # Question classification prompt (from §3)
│       ├── synthesize.txt               # Answer synthesis prompt (from §5.2)
│       └── title.txt                    # Session title generation prompt (from §5.3)
└── tests/
    ├── __init__.py
    ├── conftest.py                      # Pytest fixtures (FastAPI test client, mock Neo4j)
    ├── test_pipeline.py                 # Unit tests for each pipeline stage
    ├── test_api.py                      # Integration tests for API endpoints
    └── test_sessions.py                 # Session manager tests
```

### Frontend Changes

```
frontend/
├── src/
│   ├── pages/
│   │   └── ThreatQA.tsx                 # NEW: Main Q&A page
│   ├── components/
│   │   └── rag/                         # NEW directory
│   │       ├── ChatMessage.tsx          # Message bubble component
│   │       ├── ChatInput.tsx            # Input bar
│   │       ├── SessionList.tsx          # Session sidebar
│   │       ├── SuggestedQuestions.tsx   # Question suggestions
│   │       ├── DataTable.tsx            # Results table
│   │       ├── Minigraph.tsx            # Small graph viz
│   │       └── CypherDisplay.tsx        # Query display with copy
│   ├── types/
│   │   └── rag.ts                       # NEW: RAG API TypeScript types
│   └── App.tsx                          # MODIFIED: Add /threat-qa route
│
├── src/components/Layout.tsx            # MODIFIED: Add "Threat Q&A" nav item
└── src/pages/index.ts                   # MODIFIED: Export ThreatQA
```

### Docker Compose Changes

```yaml
# Added to docker-compose.yml
rag-service:
  build:
    context: ./backend/rag-service
    dockerfile: Dockerfile
  restart: unless-stopped
  environment:
    DATABASE_URL: postgresql://threatpulse:${DB_PASSWORD:-threatpulse123}@postgres:5432/threatpulse
    REDIS_URL: redis://redis:6379
    NEO4J_URI: bolt://neo4j:7687
    NEO4J_USER: neo4j
    NEO4J_PASSWORD: ${NEO4J_PASSWORD:-threatpulse123}
    OLLAMA_BASE_URL: ${OLLAMA_HOST:-http://ollama:11434}
    OLLAMA_MODEL: ${RAG_LLM_MODEL:-llama3.2}
  depends_on:
    postgres:
      condition: service_healthy
    redis:
      condition: service_healthy
    neo4j:
      condition: service_healthy
  networks:
    - threat-pulse-net
  labels:
    - "traefik.enable=true"
    - "traefik.http.routers.rag.rule=Host(`${TRAEFIK_BASE_HOST:-home.local}`) && PathPrefix(`/api/rag`)"
    - "traefik.http.services.rag.loadbalancer.server.port=8000"
    - "traefik.http.middlewares.rag-stripprefix.stripprefix.prefixes=/api/rag"
    - "traefik.http.routers.rag.middlewares=rag-stripprefix"
  deploy:
    resources:
      limits:
        memory: 512m
        cpus: "1.0"
```

Additionally, if Ollama is not already a service in the compose file, add:

```yaml
ollama:
  image: ollama/ollama:latest
  restart: unless-stopped
  volumes:
    - ollama-data:/root/.ollama
  ports:
    - "11434:11434"
  networks:
    - threat-pulse-net
  deploy:
    resources:
      reservations:
        devices:
          - driver: nvidia
            count: all
            capabilities: [gpu]
  # Note: GPU reservation is optional — falls back to CPU
```

And frontend env var:
```yaml
VITE_RAG_URL: "/api/rag"
```

---

## 9. Implementation Phases

### Phase 1: Foundation (Week 1-2)

**Scope: Minimal viable pipeline, no streaming, no sessions.**

- [x] Scaffold `backend/rag-service/` with FastAPI, config, Dockerfile
- [x] Implement `SchemaProvider` — introspect Neo4j labels, properties, relationship types
- [x] Implement `OllamaClient` — basic HTTP wrapper for Ollama `/api/chat`
- [x] Implement `CypherGenerator` — single-shot prompt with schema + question → Cypher
- [x] Implement `Neo4jExecutor` — run Cypher, return results
- [x] Implement `AnswerSynthesizer` — non-streaming, basic prompt
- [x] Implement `POST /api/rag/ask` (non-streaming only)
- [x] Implement `POST /api/rag/schema` (internal endpoint)
- [x] Add Docker Compose services (`rag-service`, `ollama`)
- [x] Add Traefik routing for `/api/rag`
- [x] Integration test: end-to-end question → Cypher → answer

**Deliverable**: Analyst can `curl POST /api/rag/ask` with a question and get back a JSON answer. Frontend not yet connected.

### Phase 2: Sessions & Streaming (Week 3-4)

**Scope: Persistent conversations, SSE streaming, frontend MVP.**

- [x] Implement PostgreSQL models: `sessions` table, `messages` table
- [x] Implement `SessionManager` — create session, append messages, fetch history
- [x] Implement SSE streaming in `POST /api/rag/ask` (stream parameter)
- [x] Implement `GET /api/rag/sessions` and `GET /api/rag/sessions/{id}/history`
- [x] Implement `DELETE /api/rag/sessions/{id}`
- [x] Implement `QueryClassifier` — LLM-based question type routing
- [x] Implement `QueryRouter` — first-pass graph vs non-graph
- [x] Create frontend page: `ThreatQA.tsx` with chat UI
- [x] Build `ChatMessage`, `ChatInput`, `SessionList` components
- [x] Implement SSE consumption in frontend (Fetch ReadableStream)
- [x] Implement `SuggestedQuestions` component
- [x] Wire up routing (`/threat-qa`, sidebar nav entry)

**Deliverable**: Fully functional chat UI. Analyst can start a session, ask questions, see streaming answers, revisit history.

### Phase 3: Polish & Hardening (Week 5-6)

**Scope: Answer quality, error recovery, graph visualization, caching.**

- [x] Implement `CypherValidator` — syntax parsing, write-op detection, retry logic
- [x] Add Redis caching layer for schema (TTL: 60s) and answers (TTL: 5min)
- [x] Implement citation parsing in `AnswerSynthesizer`
- [x] Build `DataTable` component — sortable, paginated table from Cypher results
- [x] Build `Minigraph` component — small D3.js/Canvas force graph for answers
- [x] Build `CypherDisplay` component — collapsible query with copy/open-in-graph
- [x] Error handling: graceful degradation for Neo4j down, LLM timeout, empty results
- [x] Session title auto-generation from first question
- [x] Add TypeScript types (`types/rag.ts`)
- [x] Test all API endpoints with pytest
- [x] Load test: 10 concurrent questions, measure p95 response time

**Deliverable**: Production-ready feature with great UX, resilient error handling, and answer visualizations.

### Timeline Summary

```
Week 1  ████████░░░░░░  Phase 1: Foundation
Week 2  ████████░░░░░░  
Week 3  ░░░░████████░░  Phase 2: Sessions & Streaming
Week 4  ░░░░████████░░  
Week 5  ░░░░░░░░██████  Phase 3: Polish & Hardening
Week 6  ░░░░░░░░██████  
```

### Effort Breakdown

| Area | Estimated Hours |
|------|----------------|
| Backend scaffolding (FastAPI, config, Docker, compose) | 8h |
| Neo4j schema provider | 4h |
| Ollama client + Cypher generation | 12h |
| Neo4j executor + answer synthesizer | 8h |
| PostgreSQL session manager | 6h |
| SSE streaming | 6h |
| Query classifier + router | 4h |
| Cypher validator + retry logic | 6h |
| Redis caching | 3h |
| Frontend: ThreatQA page + chat components | 20h |
| Frontend: DataTable + Minigraph + CypherDisplay | 16h |
| Frontend: SSE consumption + state management | 8h |
| TypeScript types + API integration | 4h |
| Testing (pytest + frontend) | 10h |
| Documentation | 4h |
| **Total** | **~119h** |
