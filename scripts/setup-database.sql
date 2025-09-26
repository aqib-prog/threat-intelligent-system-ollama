-- MITRE ATT&CK Techniques (T-codes)
CREATE TABLE IF NOT EXISTS mitre_techniques (
    stix_id TEXT PRIMARY KEY,
    external_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    detection TEXT,
    procedure_examples TEXT,
    permissions_required TEXT,
    user_interaction TEXT,
    platforms TEXT,
    effective_permissions TEXT,
    remote_support BOOLEAN DEFAULT false,
    network_requirements BOOLEAN DEFAULT false,
    impact_type TEXT,
    domain TEXT,
    is_subtechnique BOOLEAN DEFAULT false,
    tactics TEXT,
    data_sources TEXT,
    defenses_bypassed TEXT,
    system_requirements TEXT,
    attack_complexity TEXT,
    version TEXT,
    created TEXT,
    modified TEXT,
    revoked BOOLEAN DEFAULT false,
    deprecated BOOLEAN DEFAULT false
);

-- MITRE ATT&CK Mitigations (M-codes)
CREATE TABLE IF NOT EXISTS mitre_mitigations (
    stix_id TEXT PRIMARY KEY,
    external_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    platforms TEXT,
    domain TEXT,
    version TEXT,
    created TEXT,
    modified TEXT,
    revoked BOOLEAN DEFAULT false,
    deprecated BOOLEAN DEFAULT false
);

-- Technique to Mitigation Relationships
CREATE TABLE IF NOT EXISTS technique_mitigation_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    technique_id TEXT,
    mitigation_id TEXT,
    description TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (technique_id) REFERENCES mitre_techniques(stix_id),
    FOREIGN KEY (mitigation_id) REFERENCES mitre_mitigations(stix_id)
);

-- CVE Vulnerabilities (unchanged)
CREATE TABLE IF NOT EXISTS cve_vulnerabilities (
    cve_id TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    published TEXT,
    last_modified TEXT,
    vuln_status TEXT,

    -- CVSS v3.1
    cvss_v31_score REAL,
    cvss_v31_vector TEXT,
    cvss_v31_attack_vector TEXT,
    cvss_v31_attack_complexity TEXT,
    cvss_v31_privileges_required TEXT,
    cvss_v31_user_interaction TEXT,
    cvss_v31_scope TEXT,
    cvss_v31_confidentiality_impact TEXT,
    cvss_v31_integrity_impact TEXT,
    cvss_v31_availability_impact TEXT,
    cvss_v31_exploitability_score REAL,
    cvss_v31_impact_score REAL,

    -- CVSS v2
    cvss_v2_score REAL,
    cvss_v2_vector TEXT,
    cvss_v2_access_vector TEXT,
    cvss_v2_access_complexity TEXT,
    cvss_v2_authentication TEXT,
    cvss_v2_confidentiality_impact TEXT,
    cvss_v2_integrity_impact TEXT,
    cvss_v2_availability_impact TEXT,
    cvss_v2_exploitability_score REAL,
    cvss_v2_impact_score REAL,

    -- Derived fields for agent requirements
    attack_vector TEXT,
    network_requirements BOOLEAN DEFAULT false,
    platforms TEXT,
    affected_products TEXT,
    
    -- Direct API fields
    weakness TEXT,
    reference_urls TEXT,
    cpe_configurations TEXT,
    
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- MITRE to CVE Relationships
CREATE TABLE IF NOT EXISTS mitre_cve_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mitre_id TEXT,
    cve_id TEXT,
    relationship_type TEXT,
    confidence REAL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Analysis History
CREATE TABLE IF NOT EXISTS analysis_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT UNIQUE NOT NULL,
    files_analyzed TEXT,
    mitre_techniques_found TEXT,
    cve_vulnerabilities_found TEXT,
    risk_score REAL,
    report_data TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Performance Indexes

-- Technique indexes
CREATE INDEX IF NOT EXISTS idx_technique_external_id ON mitre_techniques(external_id);
CREATE INDEX IF NOT EXISTS idx_technique_name ON mitre_techniques(name);
CREATE INDEX IF NOT EXISTS idx_technique_domain ON mitre_techniques(domain);
CREATE INDEX IF NOT EXISTS idx_technique_tactics ON mitre_techniques(tactics);
CREATE INDEX IF NOT EXISTS idx_technique_platforms ON mitre_techniques(platforms);

-- Mitigation indexes
CREATE INDEX IF NOT EXISTS idx_mitigation_external_id ON mitre_mitigations(external_id);
CREATE INDEX IF NOT EXISTS idx_mitigation_name ON mitre_mitigations(name);
CREATE INDEX IF NOT EXISTS idx_mitigation_domain ON mitre_mitigations(domain);

-- Relationship indexes
CREATE INDEX IF NOT EXISTS idx_tech_mit_technique ON technique_mitigation_relationships(technique_id);
CREATE INDEX IF NOT EXISTS idx_tech_mit_mitigation ON technique_mitigation_relationships(mitigation_id);

-- CVE indexes (unchanged)
CREATE INDEX IF NOT EXISTS idx_cve_cpe ON cve_vulnerabilities(cpe_configurations);
CREATE INDEX IF NOT EXISTS idx_cve_id ON cve_vulnerabilities(cve_id);
CREATE INDEX IF NOT EXISTS idx_cve_platforms ON cve_vulnerabilities(platforms);
CREATE INDEX IF NOT EXISTS idx_cve_products ON cve_vulnerabilities(affected_products);
CREATE INDEX IF NOT EXISTS idx_cve_attack_vector ON cve_vulnerabilities(attack_vector);
CREATE INDEX IF NOT EXISTS idx_cve_score ON cve_vulnerabilities(cvss_v31_score);