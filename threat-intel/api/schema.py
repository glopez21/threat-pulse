from typing import Optional, List
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class IOCType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"
    URL = "url"
    EMAIL = "email"


class ThreatLevel(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    CRITICAL = "critical"


@dataclass
class IOCEntry:
    id: str
    type: IOCType
    value: str
    threat_level: ThreatLevel
    confidence: int
    source: str
    threat_type: str = ""
    tags: List[str] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    details: Optional[dict] = None


@dataclass
class FeedStatus:
    name: str
    connected: bool
    last_check: Optional[str] = None
    errors: Optional[str] = None


@dataclass
class Statistics:
    total_entries: int
    by_type: dict
    by_source: dict
    by_threat_level: dict


THREAT_INTEL_SCHEMA = """
type Query {
    ioc(id: ID!): IOCEntry
    iocs(type: IOCType, firstSeenAfter: String, limit: Int): [IOCEntry!]!
    lookup(ioc: String!): IOCEntry
    feedStatus(name: String): FeedStatus
    allFeedStatus: [FeedStatus!]!
    stats: Statistics!
    search(query: String!, type: IOCType): [IOCEntry!]!
}

type Mutation {
    createIOC(input: CreateIOCInput!): IOCEntry!
    updateIOC(id: ID!, input: UpdateIOCInput!): IOCEntry!
    deleteIOC(id: ID!): Boolean!
    registerWebhook(input: WebhookInput!): Webhook!
    deleteWebhook(name: String!): Boolean!
}

type Subscription {
    newIOC: IOCEntry!
    threatDetected: IOCEntry!
    feedStatusChanged: FeedStatus!
}

type IOCEntry {
    id: ID!
    type: IOCType!
    value: String!
    threatLevel: ThreatLevel!
    confidence: Int!
    source: String!
    threatType: String
    tags: [String!]!
    firstSeen: String
    lastSeen: String
    details: JSON
}

type FeedStatus {
    name: String!
    connected: Boolean!
    lastCheck: String
    errors: String
}

type Statistics {
    totalEntries: Int!
    byType: JSON!
    bySource: JSON!
    byThreatLevel: JSON!
}

type Webhook {
    name: String!
    url: String!
    events: [String!]!
    enabled: Boolean!
}

input CreateIOCInput {
    type: IOCType!
    value: String!
    threatLevel: ThreatLevel!
    confidence: Int!
    source: String!
    threatType: String
    tags: [String!]
}

input UpdateIOCInput {
    threatLevel: ThreatLevel
    confidence: Int
    tags: [String!]
}

input WebhookInput {
    name: String!
    url: String!
    events: [String!]!
    secret: String
}

enum IOCType {
    IP
    DOMAIN
    HASH
    URL
    EMAIL
}

enum ThreatLevel {
    BENIGN
    SUSPICIOUS
    MALICIOUS
    CRITICAL
}

scalar JSON
"""

GRAPHQL_RESOLVERS = {
    "Query": {
        "ioc": lambda self, info, **kwargs: None,
        "iocs": lambda self, info, **kwargs: [],
        "lookup": lambda self, info, ioc: None,
        "feedStatus": lambda self, info, name: None,
        "allFeedStatus": lambda self, info: [],
        "stats": lambda self, info: {},
        "search": lambda self, info, query, type: [],
    },
    "Mutation": {
        "createIOC": lambda self, info, input: None,
        "updateIOC": lambda self, info, id, input: None,
        "deleteIOC": lambda self, info, id: False,
        "registerWebhook": lambda self, info, input: None,
        "deleteWebhook": lambda self, info, name: False,
    },
}
