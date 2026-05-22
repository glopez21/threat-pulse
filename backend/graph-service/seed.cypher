// ============================================================
// ThreatPulse Neo4j Seed Data
// Populates the graph with sample SIEM, Asset, and Threat Intel
// nodes for RAG Q&A, Attack Graph, and Blast Radius features.
// Run with: cypher-shell -u neo4j -p <password> -f seed.cypher
// ============================================================

// CONSTRAINT (idempotent)
CREATE CONSTRAINT IF NOT EXISTS FOR (n:Node) REQUIRE n.id IS UNIQUE;

// ============================================================
// SIEM / OPERATIONAL NODES  (graph-service)
// ============================================================

// IP Addresses
MERGE (n:Node {id: 'ip:10.0.1.10'})
  SET n += {address: '10.0.1.10', first_seen: '2026-01-15T08:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'ip:10.0.1.25'})
  SET n += {address: '10.0.1.25', first_seen: '2026-01-15T08:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'ip:185.220.101.34'})
  SET n += {address: '185.220.101.34', first_seen: '2026-01-15T08:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'ip:10.0.1.50'})
  SET n += {address: '10.0.1.50', first_seen: '2026-01-10T08:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'ip:10.0.1.51'})
  SET n += {address: '10.0.1.51', first_seen: '2026-01-10T08:00:00Z', updated_at: datetime()}

// Apply secondary labels
MATCH (n:Node {id: 'ip:10.0.1.10'})   CALL apoc.create.addLabels(n, ['IP','SourceIP']) YIELD node AS _;
MATCH (n:Node {id: 'ip:10.0.1.25'})    CALL apoc.create.addLabels(n, ['IP','SourceIP']) YIELD node AS _;
MATCH (n:Node {id: 'ip:185.220.101.34'}) CALL apoc.create.addLabels(n, ['IP','DestIP']) YIELD node AS _;
MATCH (n:Node {id: 'ip:10.0.1.50'})   CALL apoc.create.addLabels(n, ['IP','SourceIP']) YIELD node AS _;
MATCH (n:Node {id: 'ip:10.0.1.51'})   CALL apoc.create.addLabels(n, ['IP','SourceIP']) YIELD node AS _;

// Hosts
MERGE (n:Node {id: 'host:server-01'})
  SET n += {name: 'server-01', first_seen: '2026-01-10T10:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'host:web-prod-01'})
  SET n += {name: 'web-prod-01', first_seen: '2026-01-10T10:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'host:db-primary'})
  SET n += {name: 'db-primary', first_seen: '2026-01-10T10:00:00Z', updated_at: datetime()}
MATCH (n:Node {id: 'host:server-01'})   CALL apoc.create.addLabels(n, ['Host']) YIELD node AS _;
MATCH (n:Node {id: 'host:web-prod-01'}) CALL apoc.create.addLabels(n, ['Host']) YIELD node AS _;
MATCH (n:Node {id: 'host:db-primary'})  CALL apoc.create.addLabels(n, ['Host']) YIELD node AS _;

// Users
MERGE (n:Node {id: 'user:john.doe'})
  SET n += {name: 'john.doe', first_seen: '2026-01-12T09:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'user:admin'})
  SET n += {name: 'admin', first_seen: '2026-01-12T09:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'user:suspicious_user'})
  SET n += {name: 'suspicious_user', first_seen: '2026-01-14T22:00:00Z', updated_at: datetime()}
MATCH (n:Node {id: 'user:john.doe'})       CALL apoc.create.addLabels(n, ['User']) YIELD node AS _;
MATCH (n:Node {id: 'user:admin'})           CALL apoc.create.addLabels(n, ['User']) YIELD node AS _;
MATCH (n:Node {id: 'user:suspicious_user'}) CALL apoc.create.addLabels(n, ['User']) YIELD node AS _;

// Processes
MERGE (n:Node {id: 'process:sshd'})
  SET n += {name: 'sshd', first_seen: '2026-01-12T09:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'process:nginx'})
  SET n += {name: 'nginx', first_seen: '2026-01-12T09:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'process:postgres'})
  SET n += {name: 'postgres', first_seen: '2026-01-12T09:00:00Z', updated_at: datetime()}
MATCH (n:Node {id: 'process:sshd'})     CALL apoc.create.addLabels(n, ['Process']) YIELD node AS _;
MATCH (n:Node {id: 'process:nginx'})     CALL apoc.create.addLabels(n, ['Process']) YIELD node AS _;
MATCH (n:Node {id: 'process:postgres'})  CALL apoc.create.addLabels(n, ['Process']) YIELD node AS _;

// SIEM Events
MERGE (n:Node {id: 'event:evt-001'})
  SET n += {event_type: 'brute_force', severity: 'HIGH', timestamp: '2026-01-15T14:30:00Z', source_ip: '185.220.101.34', updated_at: datetime()}
MERGE (n:Node {id: 'event:evt-002'})
  SET n += {event_type: 'lateral_movement', severity: 'CRITICAL', timestamp: '2026-01-15T15:00:00Z', source_ip: '10.0.1.25', updated_at: datetime()}
MERGE (n:Node {id: 'event:evt-003'})
  SET n += {event_type: 'data_exfiltration', severity: 'HIGH', timestamp: '2026-01-16T02:00:00Z', source_ip: '10.0.1.10', updated_at: datetime()}
MATCH (n:Node {id: 'event:evt-001'}) CALL apoc.create.addLabels(n, ['Event']) YIELD node AS _;
MATCH (n:Node {id: 'event:evt-002'}) CALL apoc.create.addLabels(n, ['Event']) YIELD node AS _;
MATCH (n:Node {id: 'event:evt-003'}) CALL apoc.create.addLabels(n, ['Event']) YIELD node AS _;

// SIAM Operational Edges
MATCH (e:Node {id: 'event:evt-001'}), (ip:Node {id: 'ip:185.220.101.34'})
MERGE (e)-[:FROM_SOURCE]->(ip);
MATCH (e:Node {id: 'event:evt-002'}), (ip:Node {id: 'ip:10.0.1.25'})
MERGE (e)-[:FROM_SOURCE]->(ip);
MATCH (src:Node {id: 'ip:10.0.1.25'}), (dst:Node {id: 'ip:10.0.1.10'})
MERGE (src)-[:CONNECTS_TO]->(dst);
MATCH (ip:Node {id: 'ip:10.0.1.10'}), (host:Node {id: 'host:server-01'})
MERGE (ip)-[:ASSOCIATED_WITH]->(host);
MATCH (u:Node {id: 'user:john.doe'}), (h:Node {id: 'host:server-01'})
MERGE (u)-[:LOGGED_INTO]->(h);
MATCH (u:Node {id: 'user:suspicious_user'}), (h:Node {id: 'host:web-prod-01'})
MERGE (u)-[:LOGGED_INTO]->(h);
MATCH (h:Node {id: 'host:server-01'}), (p:Node {id: 'process:sshd'})
MERGE (h)-[:RUNS]->(p);

// Threat Intel IOC nodes
MERGE (n:Node {id: 'ip:45.33.32.156'})
  SET n += {value: '45.33.32.156', malicious: true, confidence: 0.95, threat_names: 'C2 Server,Scanner', first_seen: '2026-01-14T12:00:00Z', updated_at: datetime()}
MATCH (n:Node {id: 'ip:45.33.32.156'}) CALL apoc.create.addLabels(n, ['IP','Threat']) YIELD node AS _;
MATCH (e:Node {id: 'event:evt-001'}), (t:Node {id: 'ip:45.33.32.156'})
MERGE (e)-[:TRIGGERED_THREAT {confidence: 0.95, malicious: true}]->(t);

// ============================================================
// ASSET / BLAST-RADIUS NODES
// ============================================================

// Assets
MERGE (n:Node {id: 'asset:10.0.1.50'})
  SET n += {ip: '10.0.1.50', hostname: 'db-primary', os: 'linux', criticality: 0.9, updated_at: datetime()}
MERGE (n:Node {id: 'asset:10.0.1.51'})
  SET n += {ip: '10.0.1.51', hostname: 'web-prod-01', os: 'linux', criticality: 0.8, updated_at: datetime()}
MERGE (n:Node {id: 'asset:10.0.1.52'})
  SET n += {ip: '10.0.1.52', hostname: 'web-prod-02', os: 'windows server', criticality: 0.7, updated_at: datetime()}
MERGE (n:Node {id: 'asset:10.0.1.53'})
  SET n += {ip: '10.0.1.53', hostname: 'app-server-01', os: 'linux', criticality: 0.6, updated_at: datetime()}
MERGE (n:Node {id: 'asset:10.0.1.54'})
  SET n += {ip: '10.0.1.54', hostname: 'bastion-host', os: 'linux', criticality: 0.95, updated_at: datetime()}
MATCH (n:Node {id: 'asset:10.0.1.50'}) CALL apoc.create.addLabels(n, ['Asset']) YIELD node AS _;
MATCH (n:Node {id: 'asset:10.0.1.51'}) CALL apoc.create.addLabels(n, ['Asset']) YIELD node AS _;
MATCH (n:Node {id: 'asset:10.0.1.52'}) CALL apoc.create.addLabels(n, ['Asset']) YIELD node AS _;
MATCH (n:Node {id: 'asset:10.0.1.53'}) CALL apoc.create.addLabels(n, ['Asset']) YIELD node AS _;
MATCH (n:Node {id: 'asset:10.0.1.54'}) CALL apoc.create.addLabels(n, ['Asset']) YIELD node AS _;

// Vulnerabilities
MERGE (n:Node {id: 'vuln:CVE-2024-3094'})
  SET n += {cve_id: 'CVE-2024-3094', cvss_score: 10.0, severity: 'CRITICAL', updated_at: datetime()}
MERGE (n:Node {id: 'vuln:CVE-2024-5678'})
  SET n += {cve_id: 'CVE-2024-5678', cvss_score: 7.5, severity: 'HIGH', updated_at: datetime()}
MERGE (n:Node {id: 'vuln:CVE-2023-44487'})
  SET n += {cve_id: 'CVE-2023-44487', cvss_score: 7.5, severity: 'HIGH', updated_at: datetime()}
MATCH (n:Node {id: 'vuln:CVE-2024-3094'})  CALL apoc.create.addLabels(n, ['Vulnerability']) YIELD node AS _;
MATCH (n:Node {id: 'vuln:CVE-2024-5678'})  CALL apoc.create.addLabels(n, ['Vulnerability']) YIELD node AS _;
MATCH (n:Node {id: 'vuln:CVE-2023-44487'}) CALL apoc.create.addLabels(n, ['Vulnerability']) YIELD node AS _;

// Alerts
MERGE (n:Node {id: 'alert:alert-001'})
  SET n += {alert_id: 'alert-001', severity: 'HIGH', rule_name: 'brute_force', timestamp: '2026-01-15T14:30:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'alert:alert-002'})
  SET n += {alert_id: 'alert-002', severity: 'CRITICAL', rule_name: 'lateral_movement', timestamp: '2026-01-15T15:00:00Z', updated_at: datetime()}
MERGE (n:Node {id: 'alert:alert-003'})
  SET n += {alert_id: 'alert-003', severity: 'MEDIUM', rule_name: 'unusual_data_transfer', timestamp: '2026-01-16T02:00:00Z', updated_at: datetime()}
MATCH (n:Node {id: 'alert:alert-001'}) CALL apoc.create.addLabels(n, ['Alert']) YIELD node AS _;
MATCH (n:Node {id: 'alert:alert-002'}) CALL apoc.create.addLabels(n, ['Alert']) YIELD node AS _;
MATCH (n:Node {id: 'alert:alert-003'}) CALL apoc.create.addLabels(n, ['Alert']) YIELD node AS _;

// Blast-Radius Edges
MATCH (a1:Node {id: 'asset:10.0.1.50'}),  (a2:Node {id: 'asset:10.0.1.51'}) MERGE (a1)-[:COMMUNICATES]->(a2);
MATCH (a1:Node {id: 'asset:10.0.1.50'}),  (a3:Node {id: 'asset:10.0.1.52'}) MERGE (a1)-[:COMMUNICATES]->(a3);
MATCH (a1:Node {id: 'asset:10.0.1.51'}),  (a3:Node {id: 'asset:10.0.1.52'}) MERGE (a1)-[:COMMUNICATES]->(a3);
MATCH (a1:Node {id: 'asset:10.0.1.52'}),  (a4:Node {id: 'asset:10.0.1.53'}) MERGE (a1)-[:COMMUNICATES]->(a4);
MATCH (a1:Node {id: 'asset:10.0.1.54'}),  (a2:Node {id: 'asset:10.0.1.50'}) MERGE (a1)-[:COMMUNICATES]->(a2);
MATCH (a:Node {id: 'asset:10.0.1.50'}),  (v:Node {id: 'vuln:CVE-2024-3094'})  MERGE (a)-[:HAS_VULN]->(v);
MATCH (a:Node {id: 'asset:10.0.1.51'}),  (v:Node {id: 'vuln:CVE-2024-5678'})  MERGE (a)-[:HAS_VULN]->(v);
MATCH (a:Node {id: 'asset:10.0.1.52'}),  (v:Node {id: 'vuln:CVE-2023-44487'}) MERGE (a)-[:HAS_VULN]->(v);
MATCH (u:Node {id: 'user:john.doe'}),    (a:Node {id: 'asset:10.0.1.50'})      MERGE (u)-[:LOGGED_IN]->(a);
MATCH (u:Node {id: 'user:suspicious_user'}), (a:Node {id: 'asset:10.0.1.51'}) MERGE (u)-[:LOGGED_IN]->(a);
MATCH (al:Node {id: 'alert:alert-001'}), (a:Node {id: 'asset:10.0.1.50'})      MERGE (al)-[:TRIGGERED]->(a);
MATCH (al:Node {id: 'alert:alert-002'}), (a:Node {id: 'asset:10.0.1.51'})      MERGE (al)-[:TRIGGERED]->(a);
MATCH (al:Node {id: 'alert:alert-003'}), (a:Node {id: 'asset:10.0.1.52'})      MERGE (al)-[:TRIGGERED]->(a);

// ============================================================
// THREAT INTEL / RAG KNOWLEDGE GRAPH
// ============================================================

// Threat Groups
MERGE (n:Node {id: 'tg:APT29'})
  SET n += {name: 'APT29', origin: 'Russia', motivation: 'Espionage', updated_at: datetime()}
MERGE (n:Node {id: 'tg:Lazarus'})
  SET n += {name: 'Lazarus', origin: 'North Korea', motivation: 'Financial gain', updated_at: datetime()}
MERGE (n:Node {id: 'tg:APT41'})
  SET n += {name: 'APT41', origin: 'China', motivation: 'Cyber espionage and financial gain', updated_at: datetime()}
MATCH (n:Node {id: 'tg:APT29'})   CALL apoc.create.addLabels(n, ['ThreatGroup']) YIELD node AS _;
MATCH (n:Node {id: 'tg:Lazarus'}) CALL apoc.create.addLabels(n, ['ThreatGroup']) YIELD node AS _;
MATCH (n:Node {id: 'tg:APT41'})   CALL apoc.create.addLabels(n, ['ThreatGroup']) YIELD node AS _;

// Malware
MERGE (n:Node {id: 'mw:Emotet'})
  SET n += {name: 'Emotet', type: 'Trojan', description: 'Banking trojan and malware dropper', updated_at: datetime()}
MERGE (n:Node {id: 'mw:WannaCry'})
  SET n += {name: 'WannaCry', type: 'Ransomware', description: 'Cryptoworm that encrypts files and demands ransom', updated_at: datetime()}
MERGE (n:Node {id: 'mw:CobaltStrike'})
  SET n += {name: 'Cobalt Strike', type: 'Framework', description: 'Commercial penetration testing tool used by threat actors', updated_at: datetime()}
MATCH (n:Node {id: 'mw:Emotet'})      CALL apoc.create.addLabels(n, ['Malware']) YIELD node AS _;
MATCH (n:Node {id: 'mw:WannaCry'})    CALL apoc.create.addLabels(n, ['Malware']) YIELD node AS _;
MATCH (n:Node {id: 'mw:CobaltStrike'}) CALL apoc.create.addLabels(n, ['Malware']) YIELD node AS _;

// CVEs
MERGE (n:Node {id: 'cve:CVE-2024-3094'})
  SET n += {id: 'CVE-2024-3094', description: 'XZ Utils backdoor allowing remote code execution', cvss_score: 10.0, severity: 'CRITICAL', year: '2024', updated_at: datetime()}
MERGE (n:Node {id: 'cve:CVE-2023-44487'})
  SET n += {id: 'CVE-2023-44487', description: 'HTTP/2 Rapid Reset Attack causing DDoS', cvss_score: 7.5, severity: 'HIGH', year: '2023', updated_at: datetime()}
MERGE (n:Node {id: 'cve:CVE-2024-5678'})
  SET n += {id: 'CVE-2024-5678', description: 'Privilege escalation in Linux kernel', cvss_score: 7.8, severity: 'HIGH', year: '2024', updated_at: datetime()}
MATCH (n:Node {id: 'cve:CVE-2024-3094'})  CALL apoc.create.addLabels(n, ['CVE']) YIELD node AS _;
MATCH (n:Node {id: 'cve:CVE-2023-44487'}) CALL apoc.create.addLabels(n, ['CVE']) YIELD node AS _;
MATCH (n:Node {id: 'cve:CVE-2024-5678'})  CALL apoc.create.addLabels(n, ['CVE']) YIELD node AS _;

// MITRE Techniques
MERGE (n:Node {id: 'tec:T1566.001'})
  SET n += {tid: 'T1566.001', name: 'Spearphishing Attachment', tactic: 'Initial Access', description: 'Sends spearphishing emails with malicious attachments', updated_at: datetime()}
MERGE (n:Node {id: 'tec:T1071'})
  SET n += {tid: 'T1071', name: 'Application Layer Protocol', tactic: 'Command and Control', description: 'Uses standard application layer protocols for C2', updated_at: datetime()}
MERGE (n:Node {id: 'tec:T1059'})
  SET n += {tid: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution', description: 'Adversaries may abuse command and script interpreters', updated_at: datetime()}
MERGE (n:Node {id: 'tec:T1078'})
  SET n += {tid: 'T1078', name: 'Valid Accounts', tactic: 'Defense Evasion', description: 'Adversaries use stolen credentials to bypass access controls', updated_at: datetime()}
MATCH (n:Node {id: 'tec:T1566.001'}) CALL apoc.create.addLabels(n, ['Technique']) YIELD node AS _;
MATCH (n:Node {id: 'tec:T1071'})     CALL apoc.create.addLabels(n, ['Technique']) YIELD node AS _;
MATCH (n:Node {id: 'tec:T1059'})     CALL apoc.create.addLabels(n, ['Technique']) YIELD node AS _;
MATCH (n:Node {id: 'tec:T1078'})     CALL apoc.create.addLabels(n, ['Technique']) YIELD node AS _;

// Indicators / IOCs
MERGE (n:Node {id: 'ioc:mal1.cious.com'})
  SET n += {type: 'domain', value: 'mal1.cious.com', tlp: 'AMBER', first_seen: '2026-01-10T00:00:00Z', country: 'RU', asn: 'AS12345', updated_at: datetime()}
MERGE (n:Node {id: 'ioc:192.168.1.100'})
  SET n += {type: 'ipv4', value: '192.168.1.100', tlp: 'RED', first_seen: '2026-01-12T00:00:00Z', country: 'RU', asn: 'AS54321', updated_at: datetime()}
MERGE (n:Node {id: 'ioc:hash_e056'})
  SET n += {type: 'hash', value: 'e056a2df3c8e4b9e9e3b8e0a8c0b5a4e', tlp: 'RED', first_seen: '2026-01-14T00:00:00Z', country: 'CN', asn: 'AS99999', updated_at: datetime()}
MATCH (n:Node {id: 'ioc:mal1.cious.com'}) CALL apoc.create.addLabels(n, ['Indicator']) YIELD node AS _;
MATCH (n:Node {id: 'ioc:192.168.1.100'})  CALL apoc.create.addLabels(n, ['Indicator']) YIELD node AS _;
MATCH (n:Node {id: 'ioc:hash_e056'})       CALL apoc.create.addLabels(n, ['Indicator']) YIELD node AS _;

// Sectors
MERGE (n:Node {id: 'sec:Healthcare'})
  SET n += {name: 'Healthcare', updated_at: datetime()}
MERGE (n:Node {id: 'sec:Financial Services'})
  SET n += {name: 'Financial Services', updated_at: datetime()}
MERGE (n:Node {id: 'sec:Technology'})
  SET n += {name: 'Technology', updated_at: datetime()}
MATCH (n:Node {id: 'sec:Healthcare'})         CALL apoc.create.addLabels(n, ['Sector']) YIELD node AS _;
MATCH (n:Node {id: 'sec:Financial Services'}) CALL apoc.create.addLabels(n, ['Sector']) YIELD node AS _;
MATCH (n:Node {id: 'sec:Technology'})        CALL apoc.create.addLabels(n, ['Sector']) YIELD node AS _;

// Threat Intel Edges
MATCH (g:Node {id: 'tg:APT29'}),  (m:Node {id: 'mw:Emotet'})       MERGE (g)-[:USES]->(m);
MATCH (g:Node {id: 'tg:Lazarus'}), (m:Node {id: 'mw:WannaCry'})    MERGE (g)-[:DEVELOPS]->(m);
MATCH (g:Node {id: 'tg:APT41'}),  (m:Node {id: 'mw:CobaltStrike'}) MERGE (g)-[:USES]->(m);
MATCH (g:Node {id: 'tg:APT29'}),  (t:Node {id: 'tec:T1566.001'})    MERGE (g)-[:USES]->(t);
MATCH (g:Node {id: 'tg:Lazarus'}), (t:Node {id: 'tec:T1071'})      MERGE (g)-[:USES]->(t);
MATCH (g:Node {id: 'tg:APT41'}),  (t:Node {id: 'tec:T1059'})       MERGE (g)-[:USES]->(t);
MATCH (g:Node {id: 'tg:APT29'}),  (t:Node {id: 'tec:T1078'})       MERGE (g)-[:USES]->(t);
MATCH (g:Node {id: 'tg:APT29'}),  (s:Node {id: 'sec:Healthcare'})   MERGE (g)-[:TARGETS]->(s);
MATCH (g:Node {id: 'tg:Lazarus'}), (s:Node {id: 'sec:Financial Services'}) MERGE (g)-[:TARGETS]->(s);
MATCH (g:Node {id: 'tg:APT41'}),  (s:Node {id: 'sec:Technology'})    MERGE (g)-[:TARGETS]->(s);
MATCH (m:Node {id: 'mw:Emotet'}),     (ioc:Node {id: 'ioc:mal1.cious.com'}) MERGE (m)-[:HAS_INDICATOR]->(ioc);
MATCH (m:Node {id: 'mw:WannaCry'}),   (ioc:Node {id: 'ioc:192.168.1.100'})  MERGE (m)-[:COMMUNICATES_WITH]->(ioc);
MATCH (m:Node {id: 'mw:CobaltStrike'}),(ioc:Node {id: 'ioc:hash_e056'})     MERGE (m)-[:HAS_INDICATOR]->(ioc);
MATCH (g1:Node {id: 'tg:APT29'}), (g2:Node {id: 'tg:Lazarus'}) MERGE (g1)-[:ASSOCIATED_WITH]->(g2);